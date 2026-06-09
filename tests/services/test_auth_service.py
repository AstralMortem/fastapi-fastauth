# tests/test_auth_service.py

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from fastauth.services.auth import AuthService
from fastauth.core.token import TokenPayload
from fastauth.core.context import SecurityContext, Principal
from fastauth.core.exceptions import (
    DisabledFeature,
    TokenExpired,
    TokenRevoked,
)


@pytest.fixture
def token_svc():
    return AsyncMock()


@pytest.fixture
def identity_svc():
    return AsyncMock()


@pytest.fixture
def session_svc():
    return AsyncMock()


@pytest.fixture
def authz_svc():
    return AsyncMock()


@pytest.fixture
def provider():
    provider = AsyncMock()
    provider.provider_name = "google"
    return provider


@pytest.fixture
def hooks():
    hooks = AsyncMock()
    hooks.emit = AsyncMock()
    return hooks


@pytest.fixture
def service(
    token_svc,
    identity_svc,
    session_svc,
    authz_svc,
    provider,
    hooks,
):
    return AuthService(
        token_svc=token_svc,
        identity_svc=identity_svc,
        session_svc=session_svc,
        authz_svc=authz_svc,
        providers=[provider],
        hooks=hooks,
    )

@pytest.mark.asyncio
async def test_login(
    service,
    provider,
    identity_svc,
    session_svc,
    token_svc,
    hooks,
):
    credentials = {"code": "123"}

    identity_data = SimpleNamespace()
    user = SimpleNamespace(id=1)
    identity = SimpleNamespace(id=2)
    session = SimpleNamespace(id=3)
    tokens = SimpleNamespace()

    provider.authenticate.return_value = identity_data
    identity_svc.resolve_user.return_value = (
        user,
        identity,
        False,
    )
    session_svc.open.return_value = session
    token_svc.issue.return_value = tokens

    result = await service.login(
        credentials,
        "google",
    )

    assert result is tokens

    provider.authenticate.assert_awaited_once_with(
        credentials
    )

    token_svc.issue.assert_awaited_once_with(
        1,
        3,
        None,
        None,
    )

    hooks.emit.assert_awaited_once()

@pytest.mark.asyncio
async def test_refresh(
    service,
    token_svc,
    session_svc,
    hooks,
):
    payload = TokenPayload(
        sub=1,
        session_id=123,
    )

    tokens = SimpleNamespace()

    token_svc.verify_refresh.return_value = payload
    token_svc.is_refresh_revoked.return_value = False
    token_svc.issue.return_value = tokens

    result = await service.refresh("refresh-token")

    assert result is tokens

    session_svc.validate.assert_awaited_once_with(
        123
    )

    token_svc.revoke_refresh.assert_awaited_once_with(
        "refresh-token"
    )

    hooks.emit.assert_awaited()

@pytest.mark.asyncio
async def test_refresh_revoked_token(
    service,
    token_svc,
):
    token_svc.verify_refresh.return_value = TokenPayload(
        sub=1
    )
    token_svc.is_refresh_revoked.return_value = True

    with pytest.raises(TokenRevoked):
        await service.refresh("token")

@pytest.mark.asyncio
async def test_get_security_context_with_authz(
    service,
    token_svc,
    authz_svc,
):
    payload = TokenPayload(
        sub=1,
        scopes=["read"],
    )

    ctx = SecurityContext(
        principal=Principal(id=1),
        permissions=frozenset({"read"}),
        roles=frozenset({"admin"}),
        session_id=None
    )

    token_svc.verify_access.return_value = payload
    token_svc.is_access_revoked.return_value = False
    authz_svc.build_security_context.return_value = ctx

    result = await service.get_security_context(
        "access-token"
    )

    assert result is ctx

@pytest.mark.asyncio
async def test_get_security_context_without_authz(
    token_svc,
    identity_svc,
):
    service = AuthService(
        token_svc=token_svc,
        identity_svc=identity_svc,
    )

    payload = TokenPayload(
        sub=1,
        scopes=["users.read"],
    )

    token_svc.verify_access.return_value = payload
    token_svc.is_access_revoked.return_value = False

    ctx = await service.get_security_context(
        "token"
    )

    assert ctx.principal.id == 1
    assert ctx.permissions == frozenset(
        {"users.read"}
    )

@pytest.mark.asyncio
async def test_get_security_context_revoked(
    service,
    token_svc,
):
    token_svc.verify_access.return_value = TokenPayload(
        sub=1
    )
    token_svc.is_access_revoked.return_value = True

    with pytest.raises(TokenRevoked):
        await service.get_security_context("token")

@pytest.mark.asyncio
async def test_logout(
    service,
    token_svc,
    session_svc,
):
    payload = TokenPayload(
        sub=1,
        session_id=123,
    )

    service._soft_verify_access = AsyncMock(
        return_value=payload
    )

    token_svc.has_refresh = True

    await service.logout(
        "access",
        "refresh",
    )

    token_svc.revoke_access.assert_awaited_once()
    token_svc.revoke_refresh.assert_awaited_once()
    session_svc.revoke.assert_awaited_once_with(
        123
    )

@pytest.mark.asyncio
async def test_soft_verify_access_ok(
    service,
    token_svc,
):
    payload = TokenPayload(sub=1)

    token_svc.verify_access.return_value = payload

    result = await service._soft_verify_access(
        "token"
    )

    assert result is payload

@pytest.mark.asyncio
async def test_soft_verify_access_expired(
    service,
    token_svc,
):
    payload = TokenPayload(sub=1)

    exc = TokenExpired()
    exc.payload = payload

    token_svc.verify_access.side_effect = exc

    result = await service._soft_verify_access(
        "token"
    )

    assert result is payload

@pytest.mark.asyncio
async def test_soft_verify_access_expired_without_payload(
    service,
    token_svc,
):
    token_svc.verify_access.side_effect = TokenExpired()

    with pytest.raises(TokenExpired):
        await service._soft_verify_access("token")

def test_get_provider(service, provider):
    assert service._get_provider("google") is provider


def test_get_provider_missing(service):
    with pytest.raises(DisabledFeature):
        service._get_provider("github")