"""Step-up method for OIDC-linked users: sign in again at the provider, never confirm a local password."""

import time

import pytest
from django.conf import settings as django_settings
from django.test import Client
from oidc_login.models import OidcIdentity
from oidc_login.step_up import step_up_method
from organizations.tests.factories import OrganizationFactory
from users.models import User
from users.step_up import METHOD_PASSWORD, METHOD_REAUTHENTICATE
from users.step_up import SESSION_KEY as STEP_UP_SESSION_KEY
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

PASSWORD = 'step-up-password'
TOKEN_URL = '/api/current-user/token'
STEP_UP_URL = '/api/current-user/step-up'
OIDC_METHOD = 'oidc_login.step_up.step_up_method'


@pytest.fixture
def oidc_on(settings):
    settings.OIDC_ENABLED = True
    settings.OIDC_ISSUER = 'https://idp.example.com'
    settings.OIDC_CLIENT_ID = 'client'
    settings.OIDC_CLIENT_SECRET = 'secret'
    settings.OIDC_PROVIDER_ID = 'oidc'
    settings.STEP_UP_METHOD = OIDC_METHOD
    return settings


def _user(linked: bool, provider_id: str = 'oidc', **fields) -> User:
    user = UserFactory(**fields)
    user.set_password(PASSWORD)
    user.active_organization = OrganizationFactory(created_by=user)
    user.save()
    if linked:
        OidcIdentity.objects.create(user=user, provider_id=provider_id, subject=f'sub-{user.pk}')
    return user


def _stale_session(user: User) -> Client:
    client = Client()
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    session = client.session
    session['last_login'] = time.time()
    session[STEP_UP_SESSION_KEY] = int(time.time()) - 3600
    session.save()
    client.cookies[django_settings.SESSION_COOKIE_NAME] = session.session_key
    return client


def test_linked_user_with_password_must_reauthenticate(oidc_on) -> None:
    user = _user(linked=True)
    assert user.has_usable_password()
    assert step_up_method(user) == METHOD_REAUTHENTICATE

    client = _stale_session(user)
    challenge = client.get(TOKEN_URL)
    assert challenge.status_code == 403
    assert challenge.json()['display_context']['step_up']['method'] == METHOD_REAUTHENTICATE

    confirm = client.post(STEP_UP_URL, {'current_password': PASSWORD}, content_type='application/json')
    assert confirm.status_code == 403
    assert STEP_UP_SESSION_KEY not in client.session or client.session[STEP_UP_SESSION_KEY] < time.time() - 60
    assert client.get(TOKEN_URL).status_code == 403


def test_unlinked_user_keeps_password_method(oidc_on) -> None:
    assert step_up_method(_user(linked=False)) == METHOD_PASSWORD


def test_identity_under_other_provider_keeps_password_method(oidc_on) -> None:
    assert step_up_method(_user(linked=True, provider_id='other')) == METHOD_PASSWORD


def test_linked_superuser_keeps_password_method(oidc_on) -> None:
    superuser = _user(linked=True, is_superuser=True, is_staff=True)
    assert step_up_method(superuser) == METHOD_PASSWORD

    client = _stale_session(superuser)
    confirm = client.post(STEP_UP_URL, {'current_password': PASSWORD}, content_type='application/json')
    assert confirm.status_code in (200, 201, 204)
    assert client.get(TOKEN_URL).status_code == 200


def test_oidc_off_defers_to_default(oidc_on) -> None:
    oidc_on.OIDC_ENABLED = False
    user = _user(linked=True)
    assert step_up_method(user) == METHOD_PASSWORD

    user.set_unusable_password()
    user.save()
    assert step_up_method(user) == METHOD_REAUTHENTICATE


def test_default_setting_is_untouched_when_oidc_off() -> None:
    # Test settings are loaded without OIDC_* variables, so the default hook stays in place
    assert django_settings.STEP_UP_METHOD == 'users.step_up.step_up_method'
