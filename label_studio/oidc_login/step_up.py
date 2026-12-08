"""Step-up method hook (``STEP_UP_METHOD``) while OIDC login is enabled.

A user linked to the OIDC provider may still carry a usable local password (rule 2 links existing
accounts as they are). Password login is closed for them, so confirming that stale password must not
count as a fresh proof of identity: they step up by signing in again at the provider instead.
Superusers keep the password method, because the emergency legacy route still accepts their password.
"""

from django.conf import settings
from users import step_up as default_step_up
from users.models import User


def step_up_method(user: User) -> str:
    """Return ``reauthenticate`` for a non-superuser linked to the current provider; else the default."""
    if settings.OIDC_ENABLED and not user.is_superuser:
        if user.oidc_identities.filter(provider_id=settings.OIDC_PROVIDER_ID).exists():
            return default_step_up.METHOD_REAUTHENTICATE
    return default_step_up.step_up_method(user)
