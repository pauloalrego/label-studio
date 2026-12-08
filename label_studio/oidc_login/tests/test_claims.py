import pytest
from oidc_login.claims import email_is_verified, has_required_group, profile_from_claims


@pytest.mark.parametrize(
    'claims,required,expected',
    [
        ({}, '', True),
        ({'groups': ['a', 'overleaf']}, 'overleaf', True),
        ({'groups': ['/overleaf']}, 'overleaf', True),
        ({'groups': ['/overleaf']}, '/overleaf', True),
        ({'groups': ['overleaf']}, '/overleaf', True),
        ({'groups': 'overleaf'}, 'overleaf', True),
        ({'groups': 'overleaf-admins'}, 'overleaf', False),
        ({'groups': ['overleaf-admins']}, 'overleaf', False),
        ({}, 'overleaf', False),
        ({'groups': None}, 'overleaf', False),
        ({'groups': []}, 'overleaf', False),
    ],
)
def test_has_required_group(claims, required, expected):
    assert has_required_group(claims, 'groups', required) is expected


@pytest.mark.parametrize(
    'claims,assume,expected',
    [
        ({'email_verified': True}, False, True),
        ({'email_verified': 'true'}, False, True),
        ({'email_verified': False}, False, False),
        ({'email_verified': 'false'}, False, False),
        ({}, False, False),
        ({}, True, True),
        ({'email_verified': False}, True, True),
    ],
)
def test_email_is_verified(claims, assume, expected):
    assert email_is_verified(claims, assume) is expected


def test_profile_given_and_family_name():
    claims = {'email': 'a@b.com', 'given_name': 'Ana', 'family_name': 'Silva', 'preferred_username': 'ana'}
    assert profile_from_claims(claims) == {
        'email': 'a@b.com',
        'username': 'ana',
        'first_name': 'Ana',
        'last_name': 'Silva',
    }


def test_profile_splits_name():
    profile = profile_from_claims({'email': 'a@b.com', 'name': 'Ana Maria Silva'})
    assert profile['first_name'] == 'Ana'
    assert profile['last_name'] == 'Maria Silva'


def test_profile_username_falls_back_to_email_local_part():
    assert profile_from_claims({'email': 'ana@b.com'})['username'] == 'ana'


def test_profile_email_normalized():
    assert profile_from_claims({'email': ' Paulo@Example.COM '})['email'] == 'paulo@example.com'


def test_profile_empty_claims():
    assert profile_from_claims({}) == {'email': '', 'username': '', 'first_name': '', 'last_name': ''}
