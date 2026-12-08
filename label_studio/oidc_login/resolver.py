"""Map verified OIDC claims to a local user (design spec, "User resolution")."""

import logging
from typing import Any, Mapping

from django.db import DataError, IntegrityError, transaction
from oidc_login import organizations
from oidc_login.claims import email_is_verified, has_required_group, profile_from_claims
from oidc_login.config import OidcConfig
from oidc_login.models import OidcIdentity
from users.models import User

logger = logging.getLogger(__name__)

# Re-exported as a module attribute so tests can patch `oidc_login.resolver.assign_organization`.
assign_organization = organizations.assign_organization

_FIELD_MAX_LENGTH = 256


class LoginRefused(Exception):
    """Raised when an OIDC login must not proceed; `code` selects the error page copy."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def resolve_user(claims: Mapping[str, Any], config: OidcConfig) -> User:
    """Return the local user for these claims, linking or creating it; raise LoginRefused otherwise.

    All writes happen in one transaction: a refusal never leaves a user, identity or membership behind.
    """
    try:
        with transaction.atomic():
            return _resolve(claims, config)
    except LoginRefused as exc:
        logger.info('OIDC login refused: code=%s provider=%s', exc.code, config.provider_id)
        raise
    except IntegrityError:
        logger.warning('OIDC login refused: integrity conflict while linking (provider=%s)', config.provider_id)
        raise LoginRefused('identity_conflict')
    except DataError:
        # A claim value does not fit its column (e.g. an over-long email); the transaction rolled back
        logger.warning('OIDC login refused: profile value rejected by the database (provider=%s)', config.provider_id)
        raise LoginRefused('invalid_profile')


def _resolve(claims: Mapping[str, Any], config: OidcConfig) -> User:
    if not has_required_group(claims, config.groups_claim, config.required_group):
        raise LoginRefused('not_in_group')

    subject = str(claims.get('sub') or '').strip()
    if not subject:
        raise LoginRefused('missing_subject')

    # Rule 1: an existing link wins; no email checks and no email sync.
    identity = (
        OidcIdentity.objects.select_related('user').filter(provider_id=config.provider_id, subject=subject).first()
    )
    if identity is not None:
        _ensure_active(identity.user)
        return identity.user

    profile = profile_from_claims(claims)
    email = profile['email']
    if not email:
        raise LoginRefused('missing_email')

    matches = list(User.objects.filter(email__iexact=email)[:2])
    if len(matches) > 1:
        # Two local accounts differ only by email case: never guess which one to link.
        raise LoginRefused('identity_conflict')
    if not matches:
        return _create_user(profile, subject, config)

    user = matches[0]
    if user.is_superuser or user.is_staff:  # Rule 3b
        raise LoginRefused('privileged_account')
    _ensure_active(user)  # Rule 7
    if user.oidc_identities.filter(provider_id=config.provider_id).exists():  # Rule 6
        raise LoginRefused('identity_conflict')
    if not email_is_verified(claims, config.assume_email_verified):  # Rule 3
        raise LoginRefused('unverified_email')

    # Rule 2: link the existing local user; their organization and projects are untouched.
    OidcIdentity.objects.create(user=user, provider_id=config.provider_id, subject=subject)
    logger.info('OIDC: linked existing user id=%s under provider=%s', user.pk, config.provider_id)
    return user


def _ensure_active(user: User) -> None:
    if not user.is_active:
        raise LoginRefused('inactive')


def _create_user(profile: Mapping[str, str], subject: str, config: OidcConfig) -> User:
    """Rule 4: create a user with an unusable password, an organization and the identity link."""
    user = User.objects.create_user(
        email=profile['email'],
        password=None,
        username=profile['username'][:_FIELD_MAX_LENGTH],
        first_name=profile['first_name'][:_FIELD_MAX_LENGTH],
        last_name=profile['last_name'][:_FIELD_MAX_LENGTH],
    )
    if assign_organization(user) is None:
        raise LoginRefused('no_organization')
    OidcIdentity.objects.create(user=user, provider_id=config.provider_id, subject=subject)
    logger.info('OIDC: created user id=%s under provider=%s', user.pk, config.provider_id)
    return user
