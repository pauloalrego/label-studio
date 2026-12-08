"""Emergency password route for superusers and the login pages while OIDC is on."""

import time
from typing import Any, Iterator
from unittest import mock

import pytest
from django.contrib.auth import SESSION_KEY
from django.test import Client
from oidc_login.tests.test_views import CALLBACK_URL, START_URL, FakeClient
from organizations.tests.factories import OrganizationFactory
from users.forms import INVALID_USER_ERROR
from users.models import User
from users.step_up import METHOD_REAUTHENTICATE, step_up_method
from users.step_up import SESSION_KEY as STEP_UP_SESSION_KEY
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

PASSWORD = 'testpassword'
LEGACY_URL = '/user/login/legacy/'
LOGIN_URL = '/user/login/'
NEW_UI_FLAG_TARGETS = ('users.views.flag_set', 'oidc_login.views.flag_set')
PASSWORD_INPUT = 'name="password"'
SIGNUP_LINK = '/user/signup'


def _user(**fields: Any) -> User:
    user = UserFactory(active_organization=OrganizationFactory(), **fields)
    # The factory sets the password after the last save
    user.save()
    return user


@pytest.fixture
def oidc_on(settings):
    settings.OIDC_ENABLED = True
    settings.OIDC_ISSUER = 'https://idp.example.com'
    settings.OIDC_CLIENT_ID = 'client'
    settings.OIDC_CLIENT_SECRET = 'secret'
    settings.OIDC_PROVIDER_NAME = 'Acme SSO'
    settings.OIDC_LEGACY_LOGIN = True
    settings.DISABLE_SIGNUP_WITHOUT_LINK = False
    return settings


@pytest.fixture(params=[False, True], ids=['classic-ui', 'new-ui'])
def ui_flag(request) -> Iterator[bool]:
    patches = [mock.patch(target, return_value=request.param) for target in NEW_UI_FLAG_TARGETS]
    for patch in patches:
        patch.start()
    yield request.param
    for patch in patches:
        patch.stop()


def _post(client: Client, user: User, password: str = PASSWORD, next_url: str = '') -> Any:
    url = f'{LEGACY_URL}?next={next_url}' if next_url else LEGACY_URL
    return client.post(url, {'email': user.email, 'password': password, 'persist_session': 'on'})


def test_legacy_route_is_404_when_legacy_login_off(oidc_on) -> None:
    oidc_on.OIDC_LEGACY_LOGIN = False
    client = Client()

    assert client.get(LEGACY_URL).status_code == 404
    assert _post(client, _user(is_staff=True, is_superuser=True)).status_code == 404


def test_legacy_route_is_404_when_oidc_off(oidc_on) -> None:
    oidc_on.OIDC_ENABLED = False
    client = Client()

    assert client.get(LEGACY_URL).status_code == 404
    assert _post(client, _user(is_staff=True, is_superuser=True)).status_code == 404


def test_superuser_with_right_password_logs_in(oidc_on) -> None:
    superuser = _user(is_staff=True, is_superuser=True)
    client = Client()
    before = time.time()

    response = _post(client, superuser, next_url='/projects/')

    assert response.status_code == 302
    assert response['Location'] == '/projects/'
    assert client.session[SESSION_KEY] == str(superuser.pk)
    assert client.session['last_login'] >= before
    superuser.refresh_from_db()
    assert superuser.active_organization_id is not None


def test_unsafe_next_falls_back_to_main(oidc_on) -> None:
    client = Client()

    response = _post(client, _user(is_staff=True, is_superuser=True), next_url='https://evil.example.com/')

    assert response.status_code == 302
    assert 'evil.example.com' not in response['Location']


@pytest.mark.parametrize('fields', [{}, {'is_staff': True}], ids=['normal', 'staff'])
def test_non_superuser_is_refused_with_generic_error(oidc_on, fields: dict) -> None:
    client = Client()

    response = _post(client, _user(**fields))

    assert response.status_code == 200
    assert INVALID_USER_ERROR in response.content.decode().replace('&#x27;', "'")
    assert SESSION_KEY not in client.session


def test_wrong_password_is_refused(oidc_on) -> None:
    client = Client()

    response = _post(client, _user(is_staff=True, is_superuser=True), password='wrong-password')

    assert response.status_code == 200
    assert INVALID_USER_ERROR in response.content.decode().replace('&#x27;', "'")
    assert SESSION_KEY not in client.session


def test_login_page_shows_only_oidc_button_when_oidc_on(oidc_on, ui_flag: bool) -> None:
    content = Client().get(f'{LOGIN_URL}?next=/projects/').content.decode()

    assert 'href="/auth/oidc/?next=/projects/"' in content
    assert 'Entrar com Acme SSO' in content
    assert PASSWORD_INPUT not in content
    assert SIGNUP_LINK not in content


def test_legacy_page_shows_password_form_posting_to_itself(oidc_on, ui_flag: bool) -> None:
    content = Client().get(LEGACY_URL).content.decode()

    assert PASSWORD_INPUT in content
    assert f'action="{LEGACY_URL}?next=' in content
    assert SIGNUP_LINK not in content


def test_login_page_unchanged_when_oidc_off(oidc_on, ui_flag: bool) -> None:
    oidc_on.OIDC_ENABLED = False

    content = Client().get(LOGIN_URL).content.decode()

    assert PASSWORD_INPUT in content
    assert f'action="{LOGIN_URL}?next=' in content
    assert '/auth/oidc/' not in content
    assert SIGNUP_LINK in content


def test_oidc_sign_in_through_login_page_satisfies_step_up(oidc_on) -> None:
    """`user_reauthenticate` sends SSO users to /user/login/; signing in again there with OIDC records a step-up."""
    oidc_on.OIDC_REQUIRED_GROUP = 'labelers'
    oidc_on.OIDC_ASSUME_EMAIL_VERIFIED = False
    claims = {'sub': 'sub-1', 'email': 'alice@example.com', 'email_verified': True, 'groups': ['labelers']}
    OrganizationFactory()
    client = Client()
    with mock.patch('oidc_login.views.get_client', return_value=FakeClient(claims)):
        client.get(START_URL)
        client.get(CALLBACK_URL)
    user = User.objects.get(email='alice@example.com')
    assert not user.has_usable_password()
    assert step_up_method(user) == METHOD_REAUTHENTICATE

    reauth = client.get('/user/reauthenticate/?next=/projects/')
    assert reauth['Location'] == f'{LOGIN_URL}?next=/projects/&reauth=1'
    assert SESSION_KEY not in client.session
    login_page = client.get(reauth['Location']).content.decode()
    assert 'href="/auth/oidc/?next=/projects/&reauth=1"' in login_page

    before = int(time.time())
    fresh_claims = {**claims, 'auth_time': before}
    with mock.patch('oidc_login.views.get_client', return_value=FakeClient(fresh_claims)):
        client.get(f'{START_URL}?next=/projects/&reauth=1')
        response = client.get(CALLBACK_URL)

    assert response['Location'] == '/projects/'
    assert client.session[SESSION_KEY] == str(user.pk)
    assert client.session[STEP_UP_SESSION_KEY] >= before
