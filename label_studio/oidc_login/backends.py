"""Authentication backend that closes password login while OIDC is enabled."""

import logging
from typing import Any, Optional

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.http import HttpRequest

from .config import get_config

logger = logging.getLogger(__name__)


class PasswordGuardBackend:
    """Deny password authentication when OIDC is on, except superusers while legacy login is allowed.

    Must be listed first in ``AUTHENTICATION_BACKENDS``: raising ``PermissionDenied`` makes Django's
    ``authenticate()`` stop and return ``None`` without trying later backends. Returning ``None`` lets
    the next backend (``ModelBackend``) check the password as usual. This never authenticates anyone.

    It deliberately has no ``get_user``: Django picks the first backend with ``get_user`` as the session
    backend when none is given (``Client.force_login``), and that must stay ``ModelBackend``.
    """

    def authenticate(
        self,
        request: Optional[HttpRequest],
        username: Optional[str] = None,
        password: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        if not settings.OIDC_ENABLED:
            return None
        identifiers = [value for value in (username, kwargs.get('email')) if value]
        # Every identifier must name only superusers: the next backend may look the user up by either one
        if get_config().legacy_login and identifiers and all(self._is_superuser(value) for value in identifiers):
            return None
        # Same outcome for unknown and denied accounts, so callers cannot tell them apart
        logger.info('Password authentication refused: OIDC login is enabled')
        raise PermissionDenied()

    @staticmethod
    def _is_superuser(identifier: Optional[str]) -> bool:
        if not identifier:
            return False
        matches = get_user_model().objects.filter(email__iexact=identifier)
        # Every case variant must be a superuser, or ModelBackend could log in a non-superuser twin
        return matches.exists() and not matches.filter(is_superuser=False).exists()
