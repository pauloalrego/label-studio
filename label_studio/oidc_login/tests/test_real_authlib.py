"""End to end through the real authlib client: discovery, JWKS and the token endpoint are mocked over HTTP.

The ID token is signed in the test with a freshly generated RSA key, so state, nonce, signature, issuer,
audience and expiry are all checked by authlib/joserfc exactly as in production.
"""

import logging
import time
from typing import Any, Dict, Iterator, Optional
from urllib.parse import parse_qs, urlparse

import pytest
import responses
from django.test import Client
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey
from oidc_login import client as oidc_client
from organizations.tests.factories import OrganizationFactory
from users.models import User

pytestmark = pytest.mark.django_db

ISSUER = 'https://idp.example.com'
CLIENT_ID = 'label-studio'
DISCOVERY_URL = f'{ISSUER}/.well-known/openid-configuration'
AUTHORIZE_URL = f'{ISSUER}/authorize'
TOKEN_URL = f'{ISSUER}/token'
JWKS_URL = f'{ISSUER}/jwks'
START_URL = '/auth/oidc/'
CALLBACK_URL = '/auth/oidc/callback/'
KID = 'test-key'


@pytest.fixture(scope='module')
def signing_key() -> RSAKey:
    return RSAKey.generate_key(2048, parameters={'kid': KID, 'alg': 'RS256', 'use': 'sig'})


@pytest.fixture(scope='module')
def other_key() -> RSAKey:
    return RSAKey.generate_key(2048, parameters={'kid': KID, 'alg': 'RS256', 'use': 'sig'})


@pytest.fixture(autouse=True)
def oidc_settings(settings):
    settings.OIDC_ENABLED = True
    settings.OIDC_ISSUER = ISSUER
    settings.OIDC_CLIENT_ID = CLIENT_ID
    settings.OIDC_CLIENT_SECRET = 'client-secret'
    settings.OIDC_PROVIDER_ID = 'oidc'
    settings.OIDC_REQUIRED_GROUP = 'labelers'
    settings.OIDC_GROUPS_CLAIM = 'groups'
    settings.OIDC_ASSUME_EMAIL_VERIFIED = False
    settings.OIDC_SCOPES = 'openid profile email'
    return settings


@pytest.fixture(autouse=True)
def capture_oidc_warnings(caplog: pytest.LogCaptureFixture) -> None:
    """CI runs with LOG_LEVEL=ERROR, which hides the warnings these tests assert on."""
    caplog.set_level(logging.WARNING, logger='oidc_login')


@pytest.fixture(autouse=True)
def fresh_client() -> Iterator[None]:
    """The client (and authlib's cached metadata/JWKS) is memoized per config: build a new one per test."""
    oidc_client._build_client.cache_clear()
    yield
    oidc_client._build_client.cache_clear()


@pytest.fixture
def provider(signing_key: RSAKey) -> Iterator[responses.RequestsMock]:
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mocked:
        mocked.add(
            responses.GET,
            DISCOVERY_URL,
            json={
                'issuer': ISSUER,
                'authorization_endpoint': AUTHORIZE_URL,
                'token_endpoint': TOKEN_URL,
                'jwks_uri': JWKS_URL,
                'response_types_supported': ['code'],
                'subject_types_supported': ['public'],
                'id_token_signing_alg_values_supported': ['RS256'],
            },
        )
        mocked.add(responses.GET, JWKS_URL, json=KeySet([signing_key]).as_dict(private=False))
        yield mocked


def _id_token(key: RSAKey, nonce: str, **overrides: Any) -> str:
    now = int(time.time())
    claims: Dict[str, Any] = {
        'iss': ISSUER,
        'aud': CLIENT_ID,
        'sub': 'sub-1',
        'iat': now,
        'exp': now + 300,
        'nonce': nonce,
        'email': 'alice@example.com',
        'email_verified': True,
        'groups': ['labelers'],
    }
    claims.update(overrides)
    return jwt.encode({'alg': 'RS256', 'kid': KID}, claims, key)


def _start(client: Client) -> Dict[str, str]:
    response = client.get(f'{START_URL}?next=/projects/')
    assert response.status_code == 302
    location = urlparse(response['Location'])
    assert f'{location.scheme}://{location.netloc}{location.path}' == AUTHORIZE_URL
    query = {name: values[0] for name, values in parse_qs(location.query).items()}
    assert query['code_challenge_method'] == 'S256'
    assert query['client_id'] == CLIENT_ID
    return query


def _callback(
    client: Client, provider: responses.RequestsMock, id_token: str, state: Optional[str], **extra: str
) -> Any:
    provider.add(
        responses.POST,
        TOKEN_URL,
        json={'access_token': 'at', 'token_type': 'Bearer', 'expires_in': 300, 'id_token': id_token},
    )
    params = {'code': 'auth-code', **extra}
    if state is not None:
        params['state'] = state
    return client.get(CALLBACK_URL, params)


def _assert_refused(client: Client, response: Any, caplog: Any, error: str) -> None:
    assert response.status_code == 403
    assert '_auth_user_id' not in client.session
    assert f'validation failed: {error}' in caplog.text
    assert not User.objects.filter(email='alice@example.com').exists()


def test_happy_path_signs_in(provider, signing_key) -> None:
    OrganizationFactory()
    client = Client()
    query = _start(client)

    response = _callback(client, provider, _id_token(signing_key, query['nonce']), query['state'])

    assert response.status_code == 302
    assert response['Location'] == '/projects/'
    user = User.objects.get(email='alice@example.com')
    assert client.session['_auth_user_id'] == str(user.pk)
    token_request = next(call.request for call in provider.calls if call.request.url == TOKEN_URL)
    assert 'code_verifier=' in token_request.body


def test_missing_state_is_refused(provider, signing_key, caplog) -> None:
    client = Client()
    query = _start(client)

    _assert_refused(
        client,
        _callback(client, provider, _id_token(signing_key, query['nonce']), state=None),
        caplog,
        'MismatchingStateError',
    )


def test_forged_state_is_refused(provider, signing_key, caplog) -> None:
    client = Client()
    query = _start(client)

    _assert_refused(
        client,
        _callback(client, provider, _id_token(signing_key, query['nonce']), state='forged'),
        caplog,
        'MismatchingStateError',
    )


def test_wrong_nonce_is_refused(provider, signing_key, caplog) -> None:
    client = Client()
    query = _start(client)

    _assert_refused(
        client,
        _callback(client, provider, _id_token(signing_key, 'other-nonce'), query['state']),
        caplog,
        'InvalidClaimError',
    )


def test_bad_signature_is_refused(provider, other_key, caplog) -> None:
    client = Client()
    query = _start(client)

    _assert_refused(
        client,
        _callback(client, provider, _id_token(other_key, query['nonce']), query['state']),
        caplog,
        'BadSignatureError',
    )


def test_expired_token_is_refused(provider, signing_key, caplog) -> None:
    client = Client()
    query = _start(client)
    past = int(time.time()) - 3600
    expired = _id_token(signing_key, query['nonce'], iat=past - 300, exp=past)

    _assert_refused(client, _callback(client, provider, expired, query['state']), caplog, 'ExpiredTokenError')


def test_wrong_audience_is_refused(provider, signing_key, caplog) -> None:
    client = Client()
    query = _start(client)

    _assert_refused(
        client,
        _callback(client, provider, _id_token(signing_key, query['nonce'], aud='other'), query['state']),
        caplog,
        'MissingClaimError',
    )
