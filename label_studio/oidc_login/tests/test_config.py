import pytest
from oidc_login.config import OidcConfig, get_config, is_enabled


def test_enabled_requires_issuer_client_id_and_secret(settings):
    settings.OIDC_ISSUER = 'https://idp.example.com'
    settings.OIDC_CLIENT_ID = 'client'
    settings.OIDC_CLIENT_SECRET = ''
    assert is_enabled() is False

    settings.OIDC_CLIENT_SECRET = 'secret'
    assert is_enabled() is True

    settings.OIDC_ISSUER = ''
    assert is_enabled() is False


def test_get_config_reads_defaults(settings):
    cfg = get_config()
    assert isinstance(cfg, OidcConfig)
    assert cfg.provider_id == 'oidc'
    assert cfg.provider_name == 'SSO'
    assert cfg.scopes == 'openid profile email'
    assert cfg.groups_claim == 'groups'
    assert cfg.required_group == ''
    assert cfg.legacy_login is False
    assert cfg.assume_email_verified is False


def test_get_config_reflects_overridden_settings(settings):
    settings.OIDC_ISSUER = 'https://idp.example.com'
    settings.OIDC_CLIENT_ID = 'cid'
    settings.OIDC_CLIENT_SECRET = 'sec'
    settings.OIDC_PROVIDER_ID = 'kc'
    settings.OIDC_PROVIDER_NAME = 'Keycloak'
    settings.OIDC_SCOPES = 'openid email'
    settings.OIDC_GROUPS_CLAIM = 'roles'
    settings.OIDC_REQUIRED_GROUP = 'ls-users'
    settings.OIDC_PASSWORD_URL = 'https://idp.example.com/pw'
    settings.OIDC_ASSUME_EMAIL_VERIFIED = True
    settings.OIDC_LEGACY_LOGIN = True
    cfg = get_config()
    assert cfg == OidcConfig(
        issuer='https://idp.example.com',
        client_id='cid',
        client_secret='sec',
        provider_id='kc',
        provider_name='Keycloak',
        scopes='openid email',
        groups_claim='roles',
        required_group='ls-users',
        password_url='https://idp.example.com/pw',
        assume_email_verified=True,
        legacy_login=True,
    )
    with pytest.raises(AttributeError):
        cfg.issuer = 'x'
