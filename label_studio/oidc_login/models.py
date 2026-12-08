from django.conf import settings
from django.db import models


class OidcIdentity(models.Model):
    """Links a local user to an external OIDC identity, keyed by (provider_id, sub)."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='oidc_identities')
    provider_id = models.CharField(max_length=255)
    subject = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['provider_id', 'subject'], name='oidc_identity_provider_subject_uniq'),
            # Rule 6 checks this before linking; the constraint closes the race between two concurrent links
            models.UniqueConstraint(fields=['user', 'provider_id'], name='oidc_identity_user_provider_uniq'),
        ]

    def __str__(self) -> str:
        return f'{self.provider_id}:{self.subject}'
