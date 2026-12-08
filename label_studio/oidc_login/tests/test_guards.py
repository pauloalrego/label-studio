"""While OIDC is on, no password path may create a session (except superusers on the legacy route)."""

from typing import Any

import pytest
from django.conf import settings
from django.contrib.auth import BACKEND_SESSION_KEY, SESSION_KEY, authenticate
from django.core.exceptions import PermissionDenied
from django.test import Client
from oidc_login.backends import PasswordGuardBackend
from organizations.tests.factories import OrganizationFactory
from users.models import User
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

PASSWORD = 'testpassword'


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
    settings.OIDC_LEGACY_LOGIN = False
    return settings


@pytest.fixture
def oidc_off(settings):
    settings.OIDC_ENABLED = False
    settings.OIDC_LEGACY_LOGIN = False
    return settings


@pytest.mark.parametrize(
    'fields',
    [{}, {'is_staff': True}, {'is_staff': True, 'is_superuser': True}],
    ids=['normal', 'staff', 'superuser'],
)
def test_password_authentication_is_refused_when_oidc_on(oidc_on, fields: dict) -> None:
    user = _user(**fields)

    assert authenticate(email=user.email, password=PASSWORD) is None
    assert authenticate(username=user.email, password=PASSWORD) is None


def test_unknown_email_behaves_like_known_user_when_oidc_on(oidc_on) -> None:
    assert authenticate(email='nobody@example.com', password=PASSWORD) is None


def test_legacy_login_allows_only_superusers(oidc_on) -> None:
    oidc_on.OIDC_LEGACY_LOGIN = True
    superuser = _user(is_staff=True, is_superuser=True)
    staff = _user(is_staff=True)
    normal = _user()

    assert authenticate(email=superuser.email, password=PASSWORD) == superuser
    assert authenticate(email=staff.email, password=PASSWORD) is None
    assert authenticate(email=normal.email, password=PASSWORD) is None
    assert authenticate(email='nobody@example.com', password=PASSWORD) is None


def test_guard_matches_superuser_email_case_insensitively(oidc_on) -> None:
    oidc_on.OIDC_LEGACY_LOGIN = True
    superuser = _user(is_staff=True, is_superuser=True)

    # None means "not denied here": ModelBackend then checks the password
    assert PasswordGuardBackend().authenticate(None, email=superuser.email.upper(), password=PASSWORD) is None
    assert PasswordGuardBackend().authenticate(None, username=superuser.email.upper(), password=PASSWORD) is None


def test_guard_denies_a_non_superuser_sharing_the_email_case_insensitively(oidc_on) -> None:
    oidc_on.OIDC_LEGACY_LOGIN = True
    _user(is_staff=True, is_superuser=True, email='Root@Example.com')
    twin = _user(email='root@example.com')

    assert authenticate(email=twin.email, password=PASSWORD) is None


def test_guard_denies_when_no_identifier_is_given(oidc_on) -> None:
    oidc_on.OIDC_LEGACY_LOGIN = True

    with pytest.raises(PermissionDenied):
        PasswordGuardBackend().authenticate(None, password=PASSWORD)


def test_guard_is_never_picked_as_session_backend() -> None:
    """Django uses the first backend with get_user for sessions without an explicit backend."""
    assert not hasattr(PasswordGuardBackend(), 'get_user')
    assert settings.AUTHENTICATION_BACKENDS[0] == 'oidc_login.backends.PasswordGuardBackend'
    assert 'django.contrib.auth.backends.ModelBackend' in settings.AUTHENTICATION_BACKENDS


def test_force_login_session_still_loads_the_user() -> None:
    user = _user()
    client = Client()
    client.force_login(user)

    assert client.session[BACKEND_SESSION_KEY] == 'django.contrib.auth.backends.ModelBackend'


def test_legacy_login_still_needs_the_right_password(oidc_on) -> None:
    oidc_on.OIDC_LEGACY_LOGIN = True
    superuser = _user(is_staff=True, is_superuser=True)

    assert authenticate(email=superuser.email, password='wrong') is None


def test_password_authentication_works_when_oidc_off(oidc_off) -> None:
    user = _user()

    assert authenticate(email=user.email, password=PASSWORD) == user


def test_admin_login_cannot_bypass_oidc(oidc_on) -> None:
    staff = _user(is_staff=True)
    client = Client()

    client.post('/admin/login/', {'username': staff.email, 'password': PASSWORD, 'next': '/admin/'})

    assert SESSION_KEY not in client.session


def test_admin_login_works_when_oidc_off(oidc_off) -> None:
    staff = _user(is_staff=True)
    client = Client()

    client.post('/admin/login/', {'username': staff.email, 'password': PASSWORD, 'next': '/admin/'})

    assert client.session.get(SESSION_KEY) == str(staff.pk)


@pytest.mark.parametrize('fields', [{}, {'is_staff': True, 'is_superuser': True}], ids=['normal', 'superuser'])
def test_password_post_on_user_login_is_forbidden_when_oidc_on(oidc_on, fields: dict) -> None:
    oidc_on.OIDC_LEGACY_LOGIN = True
    user = _user(**fields)
    client = Client()

    response = client.post('/user/login/', {'email': user.email, 'password': PASSWORD})

    assert response.status_code == 403
    assert SESSION_KEY not in client.session


def test_user_login_page_still_renders_when_oidc_on(oidc_on) -> None:
    assert Client().get('/user/login/').status_code == 200


def test_user_login_works_when_oidc_off(oidc_off) -> None:
    user = _user()
    client = Client()

    response = client.post('/user/login/', {'email': user.email, 'password': PASSWORD})

    assert response.status_code == 302
    assert client.session.get(SESSION_KEY) == str(user.pk)


def test_signup_is_forbidden_when_oidc_on(oidc_on) -> None:
    client = Client()

    assert client.get('/user/signup/').status_code == 403
    response = client.post('/user/signup/', {'email': 'new@example.com', 'password': 'StrongPassw0rd!'})
    assert response.status_code == 403
    assert not User.objects.filter(email='new@example.com').exists()


def test_signup_works_when_oidc_off(oidc_off) -> None:
    OrganizationFactory()
    client = Client()

    assert client.get('/user/signup/').status_code == 200
    response = client.post(
        '/user/signup/', {'email': 'new@example.com', 'password': 'StrongPassw0rd!', 'allow_newsletters': False}
    )
    assert response.status_code == 302
    assert User.objects.filter(email='new@example.com').exists()


def test_guard_checks_every_identifier_given(oidc_on) -> None:
    """A superuser email in one argument must not admit a password check for a normal account in the other."""
    oidc_on.OIDC_LEGACY_LOGIN = True
    superuser = _user(is_staff=True, is_superuser=True, email='root@example.com')
    normal = _user(email='normal@example.com')

    with pytest.raises(PermissionDenied):
        PasswordGuardBackend().authenticate(None, username=normal.email, email=superuser.email, password=PASSWORD)
    with pytest.raises(PermissionDenied):
        PasswordGuardBackend().authenticate(None, username=superuser.email, email=normal.email, password=PASSWORD)
    assert authenticate(username=normal.email, email=superuser.email, password=PASSWORD) is None
    # Both identifiers naming superusers (any case) still pass through to ModelBackend
    assert PasswordGuardBackend().authenticate(None, username='ROOT@example.com', email=superuser.email) is None


def test_api_auth_login_cannot_bypass_oidc(oidc_on) -> None:
    staff = _user(is_staff=True)
    client = Client()

    client.post('/api-auth/login/', {'username': staff.email, 'password': PASSWORD, 'next': '/'})

    assert SESSION_KEY not in client.session


def test_api_auth_login_works_when_oidc_off(oidc_off) -> None:
    staff = _user(is_staff=True)
    client = Client()

    client.post('/api-auth/login/', {'username': staff.email, 'password': PASSWORD, 'next': '/'})

    assert client.session.get(SESSION_KEY) == str(staff.pk)
