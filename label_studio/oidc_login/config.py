from dataclasses import dataclass

from django.conf import settings


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str
    provider_id: str
    provider_name: str
    scopes: str
    groups_claim: str
    required_group: str
    password_url: str
    assume_email_verified: bool
    legacy_login: bool


def is_enabled() -> bool:
    """Return True when issuer, client id and client secret are all configured."""
    return bool(settings.OIDC_ISSUER and settings.OIDC_CLIENT_ID and settings.OIDC_CLIENT_SECRET)


def get_config() -> OidcConfig:
    """Build the OIDC configuration from current settings."""
    return OidcConfig(
        issuer=settings.OIDC_ISSUER,
        client_id=settings.OIDC_CLIENT_ID,
        client_secret=settings.OIDC_CLIENT_SECRET,
        provider_id=settings.OIDC_PROVIDER_ID,
        provider_name=settings.OIDC_PROVIDER_NAME,
        scopes=settings.OIDC_SCOPES,
        groups_claim=settings.OIDC_GROUPS_CLAIM,
        required_group=settings.OIDC_REQUIRED_GROUP,
        password_url=settings.OIDC_PASSWORD_URL,
        assume_email_verified=settings.OIDC_ASSUME_EMAIL_VERIFIED,
        legacy_login=settings.OIDC_LEGACY_LOGIN,
    )
