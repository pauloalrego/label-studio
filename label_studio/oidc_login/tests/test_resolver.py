from unittest import mock

import pytest
from django.db import DataError, IntegrityError
from oidc_login import resolver
from oidc_login.config import get_config
from oidc_login.models import OidcIdentity
from oidc_login.organizations import assign_organization
from oidc_login.resolver import LoginRefused, resolve_user
from organizations.models import Organization
from organizations.tests.factories import OrganizationFactory
from users.models import User
from users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

PROVIDER = 'oidc'


@pytest.fixture(autouse=True)
def oidc_settings(settings):
    settings.OIDC_ENABLED = True
    settings.OIDC_ISSUER = 'https://idp.example.com'
    settings.OIDC_CLIENT_ID = 'client'
    settings.OIDC_CLIENT_SECRET = 'secret'
    settings.OIDC_PROVIDER_ID = PROVIDER
    settings.OIDC_REQUIRED_GROUP = ''
    settings.OIDC_ASSUME_EMAIL_VERIFIED = False
    return settings


def _claims(**extra):
    claims = {'sub': 'sub-1', 'email': 'alice@example.com', 'email_verified': True}
    claims.update(extra)
    return claims


def _refused(claims) -> str:
    with pytest.raises(LoginRefused) as exc:
        resolve_user(claims, get_config())
    return exc.value.code


# --- group / subject / email presence ---------------------------------------------------------


def test_not_in_group_refused_and_nothing_created(oidc_settings):
    oidc_settings.OIDC_REQUIRED_GROUP = 'overleaf'
    users_before = User.objects.count()
    assert _refused(_claims(groups=['other'])) == 'not_in_group'
    assert User.objects.count() == users_before
    assert OidcIdentity.objects.count() == 0


def test_group_is_not_checked_when_unset():
    user = resolve_user(_claims(), get_config())
    assert user.email == 'alice@example.com'


def test_member_of_required_group_is_accepted(oidc_settings):
    oidc_settings.OIDC_REQUIRED_GROUP = 'overleaf'
    user = resolve_user(_claims(groups=['/overleaf']), get_config())
    assert user.email == 'alice@example.com'


def test_missing_subject_refused():
    claims = _claims()
    del claims['sub']
    assert _refused(claims) == 'missing_subject'
    assert _refused(_claims(sub='  ')) == 'missing_subject'


def test_missing_email_refused_for_new_user():
    claims = _claims()
    del claims['email']
    users_before = User.objects.count()
    assert _refused(claims) == 'missing_email'
    assert User.objects.count() == users_before
    assert OidcIdentity.objects.count() == 0


# --- rule 1: existing identity ------------------------------------------------------------------


def test_rule1_existing_identity_returns_user_without_email_sync():
    user = UserFactory(email='old@example.com')
    OidcIdentity.objects.create(user=user, provider_id=PROVIDER, subject='sub-1')
    resolved = resolve_user(_claims(email='new@example.com', email_verified=False), get_config())
    assert resolved.pk == user.pk
    user.refresh_from_db()
    assert user.email == 'old@example.com'
    assert OidcIdentity.objects.count() == 1


def test_rule1_identity_under_other_provider_does_not_match():
    user = UserFactory(email='old@example.com')
    OidcIdentity.objects.create(user=user, provider_id='other', subject='sub-1')
    resolved = resolve_user(_claims(email='fresh@example.com'), get_config())
    assert resolved.pk != user.pk


# --- rule 2: link verified local user -----------------------------------------------------------


def test_rule2_links_verified_local_user_without_assigning_organization():
    org = OrganizationFactory()
    user = UserFactory(email='alice@example.com', active_organization=org)
    with mock.patch('oidc_login.resolver.assign_organization') as assign:
        resolved = resolve_user(_claims(), get_config())
    assign.assert_not_called()
    assert resolved.pk == user.pk
    assert OidcIdentity.objects.filter(user=user, provider_id=PROVIDER, subject='sub-1').exists()
    user.refresh_from_db()
    assert user.active_organization_id == org.pk
    assert user.has_usable_password()


def test_rule2_email_match_is_case_insensitive():
    user = UserFactory(email='alice@example.com')
    resolved = resolve_user(_claims(email='Alice@EXAMPLE.com'), get_config())
    assert resolved.pk == user.pk
    assert OidcIdentity.objects.filter(user=user).count() == 1


def test_rule2_stored_mixed_case_email_matches():
    user = UserFactory(email='Alice@example.com')
    resolved = resolve_user(_claims(email='alice@example.com'), get_config())
    assert resolved.pk == user.pk


# --- rule 3: unverified email ------------------------------------------------------------------


@pytest.mark.parametrize('verified', [None, False, 'false'])
def test_rule3_unverified_email_refused(verified):
    UserFactory(email='alice@example.com')
    claims = _claims(email_verified=verified)
    if verified is None:
        del claims['email_verified']
    assert _refused(claims) == 'unverified_email'
    assert OidcIdentity.objects.count() == 0


def test_rule3_assume_email_verified_links(oidc_settings):
    oidc_settings.OIDC_ASSUME_EMAIL_VERIFIED = True
    user = UserFactory(email='alice@example.com')
    claims = _claims()
    del claims['email_verified']
    assert resolve_user(claims, get_config()).pk == user.pk
    assert OidcIdentity.objects.filter(user=user).exists()


# --- rule 3b: privileged accounts --------------------------------------------------------------


@pytest.mark.parametrize('flag', ['is_superuser', 'is_staff'])
def test_rule3b_privileged_account_never_auto_linked(oidc_settings, flag):
    oidc_settings.OIDC_ASSUME_EMAIL_VERIFIED = True
    UserFactory(email='alice@example.com', **{flag: True})
    assert _refused(_claims()) == 'privileged_account'
    assert OidcIdentity.objects.count() == 0


def test_rule3b_linked_privileged_account_logs_in():
    admin = UserFactory(email='admin@example.com', is_superuser=True, is_staff=True)
    OidcIdentity.objects.create(user=admin, provider_id=PROVIDER, subject='sub-1')
    assert resolve_user(_claims(email='admin@example.com'), get_config()).pk == admin.pk


# --- rule 4: new user --------------------------------------------------------------------------


def test_rule4_creates_user_in_first_organization():
    first = OrganizationFactory()
    OrganizationFactory()
    claims = _claims(email='New.User@Example.COM', preferred_username='nuser', given_name='New', family_name='User')
    with mock.patch('oidc_login.resolver.assign_organization', wraps=assign_organization) as assign:
        user = resolve_user(claims, get_config())
    assign.assert_called_once()
    user.refresh_from_db()
    assert user.has_usable_password() is False
    assert user.email == 'new.user@example.com'
    assert user.username == 'nuser'
    assert (user.first_name, user.last_name) == ('New', 'User')
    assert not user.is_staff and not user.is_superuser
    assert OidcIdentity.objects.filter(user=user, provider_id=PROVIDER, subject='sub-1').exists()
    assert Organization.objects.first().pk == first.pk
    assert first.has_permission(user)
    assert user.active_organization_id == first.pk


def test_rule4_creates_first_organization_when_none_exists():
    assert Organization.objects.count() == 0
    user = resolve_user(_claims(name='Alice Liddell'), get_config())
    user.refresh_from_db()
    org = Organization.objects.get()
    assert org.title == 'Label Studio'
    assert org.created_by_id == user.pk
    assert user.active_organization_id == org.pk
    assert (user.first_name, user.last_name) == ('Alice', 'Liddell')
    assert user.username == 'alice'


def test_rule4_unverified_email_still_creates_new_user():
    claims = _claims(email_verified=False)
    user = resolve_user(claims, get_config())
    assert user.email == 'alice@example.com'


# --- rule 6: identity conflict -----------------------------------------------------------------


def test_rule6_user_linked_to_different_subject_refused():
    user = UserFactory(email='alice@example.com')
    OidcIdentity.objects.create(user=user, provider_id=PROVIDER, subject='sub-old')
    assert _refused(_claims(sub='sub-new')) == 'identity_conflict'
    assert list(OidcIdentity.objects.values_list('subject', flat=True)) == ['sub-old']


def test_rule6_link_under_other_provider_does_not_conflict():
    user = UserFactory(email='alice@example.com')
    OidcIdentity.objects.create(user=user, provider_id='old-provider', subject='sub-old')
    assert resolve_user(_claims(sub='sub-new'), get_config()).pk == user.pk


# --- rule 7: inactive --------------------------------------------------------------------------


def test_rule7_inactive_linked_user_refused():
    user = UserFactory(email='alice@example.com', is_active=False)
    OidcIdentity.objects.create(user=user, provider_id=PROVIDER, subject='sub-1')
    assert _refused(_claims()) == 'inactive'


def test_rule7_inactive_email_matched_user_refused():
    UserFactory(email='alice@example.com', is_active=False)
    assert _refused(_claims()) == 'inactive'
    assert OidcIdentity.objects.count() == 0


# --- organization seam / atomicity -------------------------------------------------------------


def test_no_organization_leaves_no_user_or_identity():
    users_before = User.objects.count()
    with mock.patch('oidc_login.resolver.assign_organization', return_value=None):
        assert _refused(_claims()) == 'no_organization'
    assert User.objects.count() == users_before
    assert not User.objects.filter(email='alice@example.com').exists()
    assert OidcIdentity.objects.count() == 0


def test_assign_organization_returns_none_when_add_user_refuses():
    OrganizationFactory()
    user = UserFactory(email='closed@example.com')
    with mock.patch.object(Organization, 'add_user', return_value=None):
        assert assign_organization(user) is None


def test_integrity_error_on_create_maps_to_identity_conflict():
    with mock.patch.object(User.objects, 'create_user', side_effect=IntegrityError('users_user_email_key')):
        assert _refused(_claims()) == 'identity_conflict'
    assert OidcIdentity.objects.count() == 0


def test_login_refused_carries_code():
    exc = LoginRefused('inactive')
    assert exc.code == 'inactive'
    assert resolver.LoginRefused is LoginRefused


def test_rule6_race_on_link_maps_to_identity_conflict():
    """Two concurrent first logins for one user: the unique (user, provider) constraint makes the loser refuse."""
    UserFactory(email='alice@example.com')
    with mock.patch.object(OidcIdentity.objects, 'create', side_effect=IntegrityError('oidc_identity_user_provider')):
        assert _refused(_claims()) == 'identity_conflict'
    assert OidcIdentity.objects.count() == 0


def test_data_error_on_create_is_refused_and_leaves_no_rows():
    """An over-long profile value (PostgreSQL raises DataError; SQLite does not enforce length) is a refusal."""
    users_before = User.objects.count()
    with mock.patch.object(User.objects, 'create_user', side_effect=DataError('value too long')):
        assert _refused(_claims(email='bob@example.com', sub='sub-bob')) == 'invalid_profile'
    assert User.objects.count() == users_before
    assert OidcIdentity.objects.count() == 0

