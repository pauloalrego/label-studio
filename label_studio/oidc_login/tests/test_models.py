import pytest
from django.db import IntegrityError, transaction
from oidc_login.models import OidcIdentity
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db


def test_provider_and_subject_are_unique_together():
    user = UserFactory()
    OidcIdentity.objects.create(user=user, provider_id='oidc', subject='abc')
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            OidcIdentity.objects.create(user=UserFactory(), provider_id='oidc', subject='abc')


def test_same_subject_under_different_provider_is_allowed():
    user = UserFactory()
    OidcIdentity.objects.create(user=user, provider_id='one', subject='abc')
    OidcIdentity.objects.create(user=user, provider_id='two', subject='abc')
    assert user.oidc_identities.count() == 2


def test_deleting_user_deletes_identities():
    user = UserFactory()
    OidcIdentity.objects.create(user=user, provider_id='oidc', subject='abc')
    user.delete()
    assert OidcIdentity.objects.count() == 0


def test_user_has_at_most_one_identity_per_provider():
    user = UserFactory()
    OidcIdentity.objects.create(user=user, provider_id='oidc', subject='abc')
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            OidcIdentity.objects.create(user=user, provider_id='oidc', subject='def')
    assert user.oidc_identities.count() == 1
