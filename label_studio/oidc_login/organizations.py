"""Organization assignment for users created through OIDC.

This is the only place in the OIDC flow that knows about organizations, so a future step can swap the
policy (personal organizations, invitations, ...) without touching the routes or the resolver.
"""

import logging
from typing import Optional

from organizations.models import Organization
from users.models import User

logger = logging.getLogger(__name__)

DEFAULT_ORGANIZATION_TITLE = 'Label Studio'


def assign_organization(user: User) -> Optional[Organization]:
    """Attach a newly created user to an organization, mirroring `users.functions.save_user`.

    Returns the organization, or None when the user ended up without a live membership
    (for example because `Organization.add_user` refused a closed identity).
    """
    org = Organization.objects.first()
    if org is not None:
        org.add_user(user)
    else:
        org = Organization.create_organization(created_by=user, title=DEFAULT_ORGANIZATION_TITLE)

    if not org.has_permission(user):
        logger.warning('OIDC: user id=%s was not added to organization id=%s', user.pk, org.pk)
        return None

    user.active_organization = org
    user.save(update_fields=['active_organization'])
    return org
