"""Pure helpers that interpret OIDC ID token / userinfo claims."""

import logging
from typing import Any, Mapping

logger = logging.getLogger(__name__)


def normalize_group(value: Any) -> str:
    """Group name as compared: surrounding whitespace and a leading '/' (Keycloak group paths) removed."""
    return str(value).strip().lstrip('/')


def has_required_group(claims: Mapping[str, Any], claim_name: str, required: str) -> bool:
    """Return True if no group is required or the claim contains exactly the required group.

    Matching is exact (never substring); a leading '/' is ignored on both sides.
    """
    wanted = normalize_group(required)
    if not wanted:
        return True
    value = claims.get(claim_name)
    if not value:
        return False
    values = [value] if isinstance(value, str) else list(value) if isinstance(value, (list, tuple, set)) else []
    return wanted in {normalize_group(v) for v in values}


def email_is_verified(claims: Mapping[str, Any], assume_verified: bool) -> bool:
    """Return True if the provider verified the email, or verification is assumed."""
    if assume_verified:
        return True
    value = claims.get('email_verified')
    if isinstance(value, str):
        return value.strip().lower() == 'true'
    return value is True


def profile_from_claims(claims: Mapping[str, Any]) -> dict[str, str]:
    """Build email, username, first_name and last_name from claims ('' when absent)."""
    email = str(claims.get('email') or '').strip().lower()
    first = str(claims.get('given_name') or '').strip()
    last = str(claims.get('family_name') or '').strip()
    if not first and not last:
        first, _, last = str(claims.get('name') or '').strip().partition(' ')
        last = last.strip()
    username = str(claims.get('preferred_username') or '').strip() or email.split('@')[0]
    return {'email': email, 'username': username, 'first_name': first, 'last_name': last}
