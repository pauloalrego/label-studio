import logging

from django.apps import AppConfig
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from oidc_login.claims import normalize_group

logger = logging.getLogger(__name__)

REQUIRED_SETTINGS = ('OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET')


class OidcLoginConfig(AppConfig):
    name = 'oidc_login'
    default_auto_field = 'django.db.models.AutoField'

    def ready(self) -> None:
        _refuse_partial_config()
        if not settings.OIDC_ENABLED:
            return
        if not normalize_group(settings.OIDC_REQUIRED_GROUP or ''):
            logger.warning('OIDC login is enabled but OIDC_REQUIRED_GROUP is empty: any provider user can sign in')
        if not settings.OIDC_LEGACY_LOGIN:
            logger.warning(
                'OIDC login is enabled and OIDC_LEGACY_LOGIN is off: superusers can only sign in through OIDC'
            )


def _refuse_partial_config() -> None:
    """Fail closed: a half-configured provider would otherwise leave password login silently open."""
    missing = [name for name in REQUIRED_SETTINGS if not getattr(settings, name, '')]
    if missing and len(missing) < len(REQUIRED_SETTINGS):
        # Names only: the configured values (the client secret among them) must never reach logs or tracebacks
        raise ImproperlyConfigured(
            f'OIDC login is partially configured: set {", ".join(missing)} as well, '
            'or unset the other OIDC issuer/client settings to turn OIDC login off.'
        )
