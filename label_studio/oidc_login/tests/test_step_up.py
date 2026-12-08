"""Step-up integration: an OIDC sign-in counts as a fresh proof of identity only when the IdP re-checked it."""

import time
from typing import Any, Dict

import pytest
from authlib.integrations.base_client.errors import OAuthError
from django.conf import settings as django_settings
from django.http import HttpRequest
from django.test import Client
from oidc_login.tests.test_views import (
    CALLBACK_URL,
    START_URL,
    FakeClient,
    _claims,
    _patch_client,
    oidc_settings,  # noqa: F401 (autouse fixture)
    organization,  # noqa: F401 (fixture)
)
from users.step_up import SESSION_KEY, is_recently_verified
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

REAUTH_KEY = 'oidc_reauth_started_at'
TOKEN_URL = '/api/current-user/token'


def _sign_in(client, claims: Dict[str, Any], reauth: bool, next_url: str = '/projects/'):
    fake = FakeClient(claims)
    query = f'?next={next_url}' + ('&reauth=1' if reauth else '')
    with _patch_client(fake):
        client.get(f'{START_URL}{query}')
        return client.get(CALLBACK_URL)


def _request_for(client) -> HttpRequest:
    request = HttpRequest()
    request.session = client.session
    return request


# --- start ------------------------------------------------------------------------------------


def test_start_without_reauth_has_no_prompt_and_no_session_key(client):
    session = client.session
    session[REAUTH_KEY] = int(time.time())  # stale marker from an abandoned re-authentication
    session.save()
    client.cookies[django_settings.SESSION_COOKIE_NAME] = session.session_key  # signed-cookie session engine
    assert REAUTH_KEY in client.session
    fake = FakeClient()
    with _patch_client(fake):
        response = client.get(f'{START_URL}?next=/projects/')

    assert response.status_code == 302
    assert 'prompt' not in fake.authorize_kwargs
    assert 'max_age' not in fake.authorize_kwargs
    assert REAUTH_KEY not in client.session


def test_start_with_reauth_sends_prompt_login_and_max_age_zero(client):
    fake = FakeClient()
    with _patch_client(fake):
        response = client.get(f'{START_URL}?next=/projects/&reauth=1')

    assert response.status_code == 302
    assert fake.authorize_kwargs['prompt'] == 'login'
    assert fake.authorize_kwargs['max_age'] == 0
    assert isinstance(client.session[REAUTH_KEY], int)


# --- callback ---------------------------------------------------------------------------------


def test_plain_login_does_not_record_step_up(client, organization):
    response = _sign_in(client, _claims(auth_time=int(time.time())), reauth=False)

    assert response.status_code == 302
    assert '_auth_user_id' in client.session
    assert SESSION_KEY not in client.session
    assert not is_recently_verified(_request_for(client))


def test_reauth_login_with_fresh_auth_time_records_step_up(client, organization):
    now = int(time.time())
    response = _sign_in(client, _claims(auth_time=now), reauth=True)

    assert response.status_code == 302
    verified_at = client.session[SESSION_KEY]
    assert isinstance(verified_at, int)
    assert abs(verified_at - now) <= 5
    assert is_recently_verified(_request_for(client))
    assert REAUTH_KEY not in client.session


def test_reauth_login_without_auth_time_does_not_record(client, organization):
    response = _sign_in(client, _claims(), reauth=True)

    assert response.status_code == 302
    assert '_auth_user_id' in client.session
    assert SESSION_KEY not in client.session
    assert REAUTH_KEY not in client.session


def test_reauth_login_with_stale_auth_time_does_not_record(client, organization):
    stale = int(time.time()) - 3600
    response = _sign_in(client, _claims(auth_time=stale), reauth=True)

    assert response.status_code == 302
    assert SESSION_KEY not in client.session
    assert REAUTH_KEY not in client.session


@pytest.mark.parametrize(
    'auth_time',
    [str(int(time.time())), None, float(time.time()), True],
    ids=['string', 'none', 'float', 'bool'],
)
def test_non_integer_auth_time_does_not_record(client, organization, auth_time):
    response = _sign_in(client, _claims(auth_time=auth_time), reauth=True)

    assert response.status_code == 302
    assert SESSION_KEY not in client.session
    assert REAUTH_KEY not in client.session


def test_reauth_key_is_cleared_after_refusal(client, organization):
    response = _sign_in(client, _claims(groups=['other'], auth_time=int(time.time())), reauth=True)

    assert response.status_code == 403
    assert '_auth_user_id' not in client.session
    assert REAUTH_KEY not in client.session
    assert SESSION_KEY not in client.session


# --- end to end -------------------------------------------------------------------------------


def test_oidc_user_steps_up_by_signing_in_again(client, organization):
    assert _sign_in(client, _claims(), reauth=False).status_code == 302

    challenge = client.get(TOKEN_URL)
    assert challenge.status_code == 403
    step_up = challenge.json()['display_context']['step_up']
    assert step_up['method'] == 'reauthenticate'

    reauth = client.get(step_up['reauthenticate_url'], {'next': '/user/account/'})
    assert reauth.status_code == 302
    assert 'reauth=1' in reauth['Location']
    assert '_auth_user_id' not in client.session

    login_page = client.get(reauth['Location'])
    assert login_page.status_code == 200
    assert 'reauth=1' in login_page.content.decode()

    response = _sign_in(client, _claims(auth_time=int(time.time())), reauth=True, next_url='/user/account/')
    assert response.status_code == 302
    assert response['Location'] == '/user/account/'

    assert client.get(TOKEN_URL).status_code == 200


def test_login_page_without_reauth_does_not_forward_it(client):
    response = client.get('/user/login/?next=/projects/')

    assert response.status_code == 200
    assert 'reauth=1' not in response.content.decode()


@pytest.mark.parametrize('enabled', [True, False], ids=['oidc-on', 'oidc-off'])
def test_reauthenticate_forwards_reauth_only_when_oidc_on(oidc_settings, organization, enabled: bool):
    user = UserFactory(active_organization=organization)
    client = Client()
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    session = client.session
    session['last_login'] = time.time()
    session.save()
    client.cookies[django_settings.SESSION_COOKIE_NAME] = session.session_key
    oidc_settings.OIDC_ENABLED = enabled

    response = client.get('/user/reauthenticate/', {'next': '/projects/'})

    assert response.status_code == 302
    expected = '/user/login/?next=/projects/&reauth=1' if enabled else '/user/login/?next=/projects/'
    assert response['Location'] == expected


def test_reauth_key_is_cleared_after_provider_error(client, organization):
    with _patch_client(FakeClient()):
        client.get(f'{START_URL}?next=/projects/&reauth=1')
        assert REAUTH_KEY in client.session
        response = client.get(f'{CALLBACK_URL}?error=access_denied')

    assert response.status_code == 403
    assert REAUTH_KEY not in client.session
    assert '_auth_user_id' not in client.session


def test_reauth_key_is_cleared_after_token_failure(client, organization):
    with _patch_client(FakeClient(error=OAuthError(error='invalid_grant'))):
        client.get(f'{START_URL}?next=/projects/&reauth=1')
        assert REAUTH_KEY in client.session
        response = client.get(CALLBACK_URL)

    assert response.status_code == 403
    assert REAUTH_KEY not in client.session
    assert '_auth_user_id' not in client.session
