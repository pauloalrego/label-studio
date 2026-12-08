import logging

from django.apps import AppConfig
from django.conf import settings

logger = logging.getLogger(__name__)


class OidcLoginConfig(AppConfig):
    name = 'oidc_login'
    default_auto_field = 'django.db.models.AutoField'

    def ready(self) -> None:
        if not settings.OIDC_ENABLED:
            return
        if not settings.OIDC_REQUIRED_GROUP:
            logger.warning('OIDC login is enabled but OIDC_REQUIRED_GROUP is empty: any provider user can sign in')
        if not settings.OIDC_LEGACY_LOGIN:
            logger.warning(
                'OIDC login is enabled and OIDC_LEGACY_LOGIN is off: superusers can only sign in through OIDC'
            )
