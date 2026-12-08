from unittest import mock

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError
from oidc_login.config import get_config
from oidc_login.models import OidcIdentity
from oidc_login.resolver import resolve_user
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def oidc_settings(settings):
    settings.OIDC_ENABLED = True
    settings.OIDC_ISSUER = 'https://idp.example.com'
    settings.OIDC_CLIENT_ID = 'client'
    settings.OIDC_CLIENT_SECRET = 'secret'
    settings.OIDC_PROVIDER_ID = 'oidc'
    settings.OIDC_REQUIRED_GROUP = ''
    settings.OIDC_ASSUME_EMAIL_VERIFIED = False
    return settings


def test_links_superuser_and_resolver_logs_in(settings):
    admin = UserFactory(email='admin@example.com', is_superuser=True, is_staff=True)

    call_command('oidc_link_user', 'admin@example.com', 'sub-1')

    identity = OidcIdentity.objects.get(user=admin)
    assert (identity.provider_id, identity.subject) == ('oidc', 'sub-1')
    claims = {'sub': 'sub-1', 'email': 'admin@example.com', 'email_verified': True}
    assert resolve_user(claims, get_config()) == admin


def test_unknown_user_raises():
    with pytest.raises(CommandError):
        call_command('oidc_link_user', 'nobody@example.com', 'sub-1')


def test_subject_already_linked_raises():
    other = UserFactory(email='other@example.com')
    OidcIdentity.objects.create(user=other, provider_id='oidc', subject='sub-1')
    UserFactory(email='alice@example.com')

    with pytest.raises(CommandError):
        call_command('oidc_link_user', 'alice@example.com', 'sub-1')


def test_user_already_has_identity_for_provider_raises():
    user = UserFactory(email='alice@example.com')
    OidcIdentity.objects.create(user=user, provider_id='oidc', subject='sub-old')

    with pytest.raises(CommandError):
        call_command('oidc_link_user', 'alice@example.com', 'sub-new')
    assert OidcIdentity.objects.filter(user=user).count() == 1


def test_provider_id_option():
    user = UserFactory(email='alice@example.com')

    call_command('oidc_link_user', 'alice@example.com', 'sub-1', '--provider-id', 'other')

    assert OidcIdentity.objects.get(user=user).provider_id == 'other'


def test_email_lookup_is_case_insensitive():
    user = UserFactory(email='alice@example.com')

    call_command('oidc_link_user', 'ALICE@Example.COM', 'sub-1')

    assert OidcIdentity.objects.filter(user=user, subject='sub-1').exists()


def test_integrity_error_on_link_maps_to_command_error():
    """A concurrent link of the same user (unique user+provider) surfaces as CommandError, not a traceback."""
    user = UserFactory(email='alice@example.com')

    with mock.patch.object(OidcIdentity.objects, 'create', side_effect=IntegrityError('oidc_identity_user_provider')):
        with pytest.raises(CommandError, match='identity conflict'):
            call_command('oidc_link_user', 'alice@example.com', 'sub-1')
    assert not OidcIdentity.objects.filter(user=user).exists()


def test_multiple_case_insensitive_matches_raise():
    UserFactory(email='alice@example.com')
    UserFactory(email='Alice@example.com')

    with pytest.raises(CommandError, match='More than one user'):
        call_command('oidc_link_user', 'alice@example.com', 'sub-1')
    assert OidcIdentity.objects.count() == 0


@pytest.mark.parametrize('sub', ['', '   '], ids=['empty', 'whitespace'])
def test_empty_subject_raises(sub: str):
    UserFactory(email='alice@example.com')

    with pytest.raises(CommandError, match='subject must not be empty'):
        call_command('oidc_link_user', 'alice@example.com', sub)
    assert OidcIdentity.objects.count() == 0


@pytest.mark.parametrize('provider_id', ['', '   '], ids=['empty', 'whitespace'])
def test_empty_provider_id_raises(provider_id: str):
    UserFactory(email='alice@example.com')

    with pytest.raises(CommandError, match='provider id must not be empty'):
        call_command('oidc_link_user', 'alice@example.com', 'sub-1', '--provider-id', provider_id)
    assert OidcIdentity.objects.count() == 0


def test_provider_id_is_trimmed():
    user = UserFactory(email='alice@example.com')

    call_command('oidc_link_user', 'alice@example.com', 'sub-1', '--provider-id', '  other  ')

    assert OidcIdentity.objects.get(user=user).provider_id == 'other'
