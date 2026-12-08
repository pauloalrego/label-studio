import logging
import time
from typing import Any, Dict, Optional
from unittest import mock

import pytest
from authlib.integrations.base_client.errors import MismatchingStateError, OAuthError
from django.conf import settings as django_settings
from django.db import DataError
from django.http import HttpRequest, HttpResponseRedirect
from oidc_login.models import OidcIdentity
from organizations.tests.factories import OrganizationFactory
from users.models import User
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

START_URL = '/auth/oidc/'
CALLBACK_URL = '/auth/oidc/callback/'
PROVIDER_URL = 'https://idp/authorize'
SECRET_TOKEN = 'access-token-should-never-be-logged'


class FakeClient:
    """Stands in for the authlib remote app; never touches the network."""

    def __init__(self, claims: Optional[Dict[str, Any]] = None, error: Optional[Exception] = None) -> None:
        self.claims = claims or {}
        self.error = error
        self.redirect_uri: Optional[str] = None
        self.authorize_kwargs: Optional[Dict[str, Any]] = None

    def authorize_redirect(self, request: HttpRequest, redirect_uri: str, **kwargs: Any) -> HttpResponseRedirect:
        self.redirect_uri = redirect_uri
        self.authorize_kwargs = kwargs
        return HttpResponseRedirect(PROVIDER_URL)

    def authorize_access_token(self, request: HttpRequest) -> Dict[str, Any]:
        if self.error is not None:
            raise self.error
        return {'access_token': SECRET_TOKEN, 'id_token': 'raw-id-token', 'userinfo': self.claims}


@pytest.fixture(autouse=True)
def oidc_settings(settings):
    settings.OIDC_ENABLED = True
    settings.OIDC_ISSUER = 'https://idp.example.com'
    settings.OIDC_CLIENT_ID = 'client'
    settings.OIDC_CLIENT_SECRET = 'secret'
    settings.OIDC_PROVIDER_ID = 'oidc'
    settings.OIDC_REQUIRED_GROUP = 'labelers'
    settings.OIDC_GROUPS_CLAIM = 'groups'
    settings.OIDC_ASSUME_EMAIL_VERIFIED = False
    return settings


@pytest.fixture
def organization():
    return OrganizationFactory()


def _claims(**extra: Any) -> Dict[str, Any]:
    claims = {'sub': 'sub-1', 'email': 'alice@example.com', 'email_verified': True, 'groups': ['labelers']}
    claims.update(extra)
    return claims


def _patch_client(fake: FakeClient):
    return mock.patch('oidc_login.views.get_client', return_value=fake)


def _login_via_oidc(client, fake: FakeClient, next_url: Optional[str] = None, callback_query: str = ''):
    with _patch_client(fake):
        start_url = START_URL if next_url is None else f'{START_URL}?next={next_url}'
        client.get(start_url)
        return client.get(f'{CALLBACK_URL}{callback_query}')


# --- start ------------------------------------------------------------------------------------


def test_start_redirects_to_provider_and_stores_next(client):
    fake = FakeClient()
    with _patch_client(fake):
        response = client.get(f'{START_URL}?next=/projects/')
    assert response.status_code == 302
    assert response['Location'] == PROVIDER_URL
    assert client.session['oidc_next'] == '/projects/'
    assert fake.redirect_uri.endswith(CALLBACK_URL)


def test_start_when_disabled_returns_404(client, oidc_settings):
    oidc_settings.OIDC_ENABLED = False
    with _patch_client(FakeClient()):
        assert client.get(START_URL).status_code == 404
        assert client.get(CALLBACK_URL).status_code == 404


def test_start_when_already_logged_in_redirects_to_next(client, organization):
    user = UserFactory(active_organization=organization)
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    session = client.session
    session['last_login'] = time.time()  # what users.functions.login stamps; the timeout middleware needs it
    session.save()
    client.cookies[django_settings.SESSION_COOKIE_NAME] = session.session_key  # signed-cookie session engine
    fake = FakeClient()
    with _patch_client(fake):
        response = client.get(f'{START_URL}?next=/projects/')
    assert response.status_code == 302
    assert response['Location'] == '/projects/'
    assert fake.redirect_uri is None


# --- callback ---------------------------------------------------------------------------------


def test_callback_logs_in_member_and_redirects_to_next(client, organization):
    response = _login_via_oidc(client, FakeClient(_claims()), next_url='/projects/')

    assert response.status_code == 302
    assert response['Location'] == '/projects/'
    user = User.objects.get(email='alice@example.com')
    assert client.session['_auth_user_id'] == str(user.pk)
    assert client.session.get('last_login')
    assert user.active_organization is not None
    assert 'oidc_next' not in client.session


def test_callback_sets_active_organization_for_linked_user_without_one(client, organization):
    user = UserFactory(email='alice@example.com')
    organization.add_user(user)
    User.objects.filter(pk=user.pk).update(active_organization=None)
    OidcIdentity.objects.create(user=user, provider_id='oidc', subject='sub-1')

    response = _login_via_oidc(client, FakeClient(_claims()))

    assert response.status_code == 302
    user.refresh_from_db()
    assert user.active_organization_id == organization.pk
    assert client.session['_auth_user_id'] == str(user.pk)


def test_callback_refuses_non_member_with_403(client, organization):
    response = _login_via_oidc(client, FakeClient(_claims(groups=['other'])))

    assert response.status_code == 403
    assert b'not a member of the group' in response.content
    assert '_auth_user_id' not in client.session
    assert not User.objects.filter(email='alice@example.com').exists()


@pytest.mark.parametrize(
    'error',
    [OAuthError(error='invalid_grant'), MismatchingStateError()],
    ids=['oauth_error', 'mismatching_state'],
)
def test_callback_provider_error_is_403_not_500(client, organization, error):
    # The provider sends the user back with ?error=...
    response = _login_via_oidc(client, FakeClient(_claims()), callback_query='?error=access_denied')
    assert response.status_code == 403
    assert b'could not complete the sign-in' in response.content
    assert '_auth_user_id' not in client.session

    # The token exchange (or state check) fails inside authlib.
    response = _login_via_oidc(client, FakeClient(error=error))
    assert response.status_code == 403
    assert b'could not complete the sign-in' in response.content
    assert '_auth_user_id' not in client.session


def test_callback_without_id_token_claims_is_403(client, organization):
    fake = FakeClient()
    fake.authorize_access_token = lambda request: {'access_token': SECRET_TOKEN}
    response = _login_via_oidc(client, fake)
    assert response.status_code == 403
    assert '_auth_user_id' not in client.session


@pytest.mark.parametrize('next_url', ['https://evil.example/', '//evil.example/'])
def test_unsafe_next_is_ignored(client, organization, next_url):
    response = _login_via_oidc(client, FakeClient(_claims()), next_url=next_url)
    assert response.status_code == 302
    assert response['Location'] == '/'
    assert '_auth_user_id' in client.session


def test_callback_logs_without_leaking_claims(client, organization, caplog):
    with caplog.at_level(logging.DEBUG):
        response = _login_via_oidc(client, FakeClient(_claims(groups=['other'])))

    assert response.status_code == 403
    warnings = [r for r in caplog.records if r.name == 'oidc_login.views' and r.levelno == logging.WARNING]
    assert any('not_in_group' in r.getMessage() for r in warnings)
    all_logs = caplog.text
    assert SECRET_TOKEN not in all_logs
    assert 'raw-id-token' not in all_logs
    assert 'alice@example.com' not in all_logs


def test_linked_user_without_membership_is_403_not_500(client, organization):
    user = UserFactory(email='alice@example.com')
    user.om_through.all().delete()
    User.objects.filter(pk=user.pk).update(active_organization=None)
    OidcIdentity.objects.create(user=user, provider_id='oidc', subject='sub-1')

    response = _login_via_oidc(client, FakeClient(_claims()))

    assert response.status_code == 403
    assert '_auth_user_id' not in client.session


def test_get_client_uses_discovery_and_pkce():
    from oidc_login.client import get_client

    oidc_client = get_client()
    assert oidc_client is get_client()
    assert oidc_client.client_id == 'client'
    assert oidc_client._server_metadata_url == 'https://idp.example.com/.well-known/openid-configuration'
    assert oidc_client.client_kwargs == {'scope': 'openid profile email', 'code_challenge_method': 'S256'}


def test_callback_profile_rejected_by_database_is_403_with_message(client, organization):
    with mock.patch.object(User.objects, 'create_user', side_effect=DataError('value too long')):
        response = _login_via_oidc(client, FakeClient(_claims()))

    assert response.status_code == 403
    assert 'cannot store' in response.content.decode()
    assert '_auth_user_id' not in client.session
    assert not User.objects.filter(email='alice@example.com').exists()
