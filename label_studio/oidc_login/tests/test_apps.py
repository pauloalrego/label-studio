"""Startup checks in ``OidcLoginConfig.ready()``."""

import logging

import pytest
from django.apps import apps
from django.core.exceptions import ImproperlyConfigured

REQUIRED = ('OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET')
VALUES = {'OIDC_ISSUER': 'https://idp.example.com', 'OIDC_CLIENT_ID': 'cid-7f3a', 'OIDC_CLIENT_SECRET': 'sec-9b1e'}


def _ready() -> None:
    apps.get_app_config('oidc_login').ready()


@pytest.fixture
def oidc_unset(settings):
    for name in REQUIRED:
        setattr(settings, name, '')
    settings.OIDC_ENABLED = False
    settings.OIDC_REQUIRED_GROUP = ''
    settings.OIDC_LEGACY_LOGIN = False
    return settings


def test_nothing_set_is_silent(oidc_unset, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger='oidc_login.apps'):
        _ready()
    assert caplog.records == []


@pytest.mark.parametrize(
    'present',
    [('OIDC_ISSUER',), ('OIDC_CLIENT_ID',), ('OIDC_CLIENT_SECRET',), ('OIDC_ISSUER', 'OIDC_CLIENT_ID')],
    ids=['issuer', 'client-id', 'secret', 'issuer+client-id'],
)
def test_partial_config_refuses_to_start(oidc_unset, present) -> None:
    for name in present:
        setattr(oidc_unset, name, VALUES[name])

    with pytest.raises(ImproperlyConfigured) as exc:
        _ready()

    message = str(exc.value)
    for name in REQUIRED:
        assert (name in message) == (name not in present)
    for value in VALUES.values():
        assert value not in message


def test_full_config_starts(oidc_unset) -> None:
    for name, value in VALUES.items():
        setattr(oidc_unset, name, value)
    oidc_unset.OIDC_ENABLED = True
    oidc_unset.OIDC_REQUIRED_GROUP = 'labelers'
    oidc_unset.OIDC_LEGACY_LOGIN = True

    _ready()


@pytest.mark.parametrize('group', ['', '/', '  ', ' / '], ids=['empty', 'slash', 'spaces', 'slash-spaces'])
def test_required_group_that_normalizes_to_empty_warns(oidc_unset, caplog, group: str) -> None:
    for name, value in VALUES.items():
        setattr(oidc_unset, name, value)
    oidc_unset.OIDC_ENABLED = True
    oidc_unset.OIDC_REQUIRED_GROUP = group

    with caplog.at_level(logging.WARNING, logger='oidc_login.apps'):
        _ready()

    assert any('OIDC_REQUIRED_GROUP' in record.getMessage() for record in caplog.records)


def test_real_required_group_does_not_warn(oidc_unset, caplog) -> None:
    for name, value in VALUES.items():
        setattr(oidc_unset, name, value)
    oidc_unset.OIDC_ENABLED = True
    oidc_unset.OIDC_REQUIRED_GROUP = '/labelers'

    with caplog.at_level(logging.WARNING, logger='oidc_login.apps'):
        _ready()

    assert not any('OIDC_REQUIRED_GROUP' in record.getMessage() for record in caplog.records)
