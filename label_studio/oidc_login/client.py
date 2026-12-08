"""authlib remote application for the configured OIDC provider."""

from functools import lru_cache

from authlib.integrations.django_client import DjangoOAuth2App, OAuth
from oidc_login.config import OidcConfig, get_config

CLIENT_NAME = 'oidc'


@lru_cache(maxsize=1)
def _build_client(config: OidcConfig) -> DjangoOAuth2App:
    """Register the provider once per configuration; authlib caches discovery metadata and JWKS on the app."""
    oauth = OAuth()
    oauth.register(
        name=CLIENT_NAME,
        client_id=config.client_id,
        client_secret=config.client_secret,
        server_metadata_url=f'{config.issuer.rstrip("/")}/.well-known/openid-configuration',
        client_kwargs={'scope': config.scopes, 'code_challenge_method': 'S256'},
    )
    return oauth.create_client(CLIENT_NAME)


def get_client() -> DjangoOAuth2App:
    """Return the lazily built authlib client for the current OIDC settings."""
    return _build_client(get_config())
