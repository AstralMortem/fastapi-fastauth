# tests/test_fastauth.py

from unittest.mock import AsyncMock

import pytest
from fastapi.params import Depends

from fastauth.fastauth import FastAuth
from fastauth.integration.hooks import HookRegistry


class DummySettings:
    pass


class DummyTransport:
    async def extract(self, request):
        return "token"


async def auth_service_dep(settings, hooks):
    pass


@pytest.fixture
def settings():
    return DummySettings()


@pytest.fixture
def transport():
    return DummyTransport()


@pytest.fixture
def auth(settings, transport):
    return FastAuth(
        settings=settings,
        auth_service_dep=auth_service_dep,
        transports=transport,
    )


def test_single_transport(auth, transport):
    assert auth._access_transport is transport
    assert auth._refresh_transport is None


def test_tuple_transports(settings):
    access = DummyTransport()
    refresh = DummyTransport()

    auth = FastAuth(
        settings=settings,
        auth_service_dep=auth_service_dep,
        transports=(access, refresh),
    )

    assert auth._access_transport is access
    assert auth._refresh_transport is refresh


def test_hooks_created(auth):
    assert isinstance(auth.hooks, HookRegistry)


def test_authenticated_returns_depends(auth):
    dep = auth.authenticated()

    assert isinstance(dep, Depends)


def test_current_user_returns_depends(auth):
    async def get_user(ctx):
        return {"id": 1}

    dep = auth.current_user(get_user)

    assert isinstance(dep, Depends)


def test_require_role_returns_depends(auth):
    dep = auth.require_role("admin")

    assert isinstance(dep, Depends)


def test_require_permission_returns_depends(auth):
    dep = auth.require_permission("users.read")

    assert isinstance(dep, Depends)


def test_service_property_returns_depends(auth):
    dep = auth.Service

    assert isinstance(dep, Depends)