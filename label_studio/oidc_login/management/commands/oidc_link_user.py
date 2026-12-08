import logging
from typing import Any

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import IntegrityError, transaction
from oidc_login.models import OidcIdentity
from users.models import User

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = (
        'Link an existing user (looked up by email, case-insensitive) to an OIDC subject. '
        'Use it for superuser/staff accounts, which are never linked automatically.'
    )

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument('email', help='Email of the existing local user')
        parser.add_argument('sub', help='OIDC "sub" claim of the identity to link')
        parser.add_argument(
            '--provider-id',
            default=settings.OIDC_PROVIDER_ID,
            help='Provider id the identity belongs to (default: settings.OIDC_PROVIDER_ID)',
        )

    def handle(self, *args: Any, **options: Any) -> None:
        email: str = options['email'].strip()
        subject: str = options['sub'].strip()
        provider_id: str = (options['provider_id'] or '').strip()
        if not subject:
            raise CommandError('The OIDC subject must not be empty.')
        if not provider_id:
            raise CommandError('The provider id must not be empty.')

        users = list(User.objects.filter(email__iexact=email)[:2])
        if not users:
            raise CommandError(f'No user with email {email!r} exists.')
        if len(users) > 1:
            raise CommandError(f'More than one user matches email {email!r} case-insensitively; refusing to guess.')
        user = users[0]

        if OidcIdentity.objects.filter(provider_id=provider_id, subject=subject).exists():
            raise CommandError(f'Subject {subject!r} is already linked for provider {provider_id!r}.')
        if user.oidc_identities.filter(provider_id=provider_id).exists():
            raise CommandError(f'User {user.email!r} already has an identity for provider {provider_id!r}.')

        try:
            with transaction.atomic():
                OidcIdentity.objects.create(user=user, provider_id=provider_id, subject=subject)
        except IntegrityError as exc:
            raise CommandError(f'Could not link: identity conflict ({exc}).') from exc

        logger.info('Linked user id=%s to OIDC identity provider=%s', user.pk, provider_id)
        self.stdout.write(self.style.SUCCESS(f'Linked {user.email} to {provider_id}:{subject}'))
