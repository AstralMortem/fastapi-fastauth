# tests/test_auth_service.py

from __future__ import annotations

import hashlib
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from fastauth.service import (
    BaseAuthService,
    IntUserMixin,
    TokenBundle,
)
from fastauth.types.dto import (
    IdentityData,
    TokenPayload,
)
from fastauth.exceptions import (
    BadRequest,
    DisabledFeature,
    NotFound,
    SessionRevoked,
    TokenRevoked,
)


class AuthService(IntUserMixin, BaseAuthService):
    async def create_user(self, identity_data):
        return SimpleNamespace(id=999)

    async def on_before_login(self, *args):
        pass

    async def on_after_login(self, *args):
        pass

    async def on_before_refresh(self, *args):
        pass

    async def on_after_refresh(self, *args):
        pass

    async def on_before_logout(self, *args):
        pass

    async def on_after_logout(self):
        pass

    async def on_after_recive_sctx(self, *args):
        pass

    async def on_after_new_identity(self, *args):
        pass


@pytest.fixture
def access_strategy():
    return AsyncMock()


@pytest.fixture
def refresh_strategy():
    return AsyncMock()


@pytest.fixture
def access_transport():
    return object()


@pytest.fixture
def refresh_transport():
    return object()


@pytest.fixture
def provider():
    p = AsyncMock()
    p.provider_name = "password"
    return p


@pytest.fixture
def config():
    return SimpleNamespace(
        AUTOREGISTER_USER=True,
    )


@pytest.fixture
def service(
    config,
    provider,
    access_strategy,
    refresh_strategy,
    access_transport,
    refresh_transport,
):
    return AuthService(
        request=AsyncMock(),
        config=config,
        access_token_bundle=TokenBundle(
            strategy=access_strategy,
            transport=access_transport,
            lifetime=100,
        ),
        refresh_token_bundle=TokenBundle(
            strategy=refresh_strategy,
            transport=refresh_transport,
            lifetime=200,
        ),
        providers=[provider],
        user_repo=AsyncMock(),
        identity_repo=AsyncMock(),
        session_repo=AsyncMock(),
        role_repo=AsyncMock(),
        permission_repo=AsyncMock(),
    )


# --------------------------------------------------
# provider
# --------------------------------------------------


@pytest.mark.asyncio
async def test_get_provider_success(service):
    provider = service._get_provider("password")
    assert provider.provider_name == "password"


@pytest.mark.asyncio
async def test_get_provider_not_found(service):
    with pytest.raises(DisabledFeature):
        service._get_provider("unknown")


# --------------------------------------------------
# resolve user
# --------------------------------------------------


@pytest.mark.asyncio
async def test_resolve_existing_user_updates_metadata(service):
    identity = SimpleNamespace(user_id=10)
    user = SimpleNamespace(id=10)

    service.identity_repo.get_by_provider.return_value = identity
    service.user_repo.get.return_value = user

    data = IdentityData(
        provider="google",
        provider_user_id="123",
        metadata={"avatar": "url"},
    )

    result = await service._resolve_user(data)

    assert result is user

    service.identity_repo.update.assert_awaited_once()


@pytest.mark.asyncio
async def test_resolve_existing_identity_missing_user(service):
    service.identity_repo.get_by_provider.return_value = SimpleNamespace(user_id=1)
    service.user_repo.get.return_value = None

    with pytest.raises(
        NotFound,
        match="Identity exist but user not found",
    ):
        await service._resolve_user(
            IdentityData(
                provider="google",
                provider_user_id="123",
            )
        )


@pytest.mark.asyncio
async def test_resolve_user_autoregistration_disabled(
    service,
):
    service.config.AUTOREGISTER_USER = False

    service.identity_repo.get_by_provider.return_value = None

    with pytest.raises(
        NotFound,
        match="autoregistration disabled",
    ):
        await service._resolve_user(
            IdentityData(
                provider="google",
                provider_user_id="123",
            )
        )


@pytest.mark.asyncio
async def test_resolve_user_autocreate(
    service,
):
    service.identity_repo.get_by_provider.return_value = None

    user = await service._resolve_user(
        IdentityData(
            provider="google",
            provider_user_id="123",
        )
    )

    assert user.id == 999

    service.identity_repo.create.assert_awaited_once()


# --------------------------------------------------
# attach identity
# --------------------------------------------------


@pytest.mark.asyncio
async def test_attach_identity_success(
    service,
    provider,
):
    provider.authenticate.return_value = IdentityData(
        provider="google",
        provider_user_id="123",
        metadata={"x": 1},
    )

    service.identity_repo.get_by_provider.return_value = None

    await service.attach_identity(
        user_id=1,
        provider_name="password",
        credentials={},
    )

    service.identity_repo.create.assert_awaited_once()


@pytest.mark.asyncio
async def test_attach_identity_duplicate(
    service,
    provider,
):
    provider.authenticate.return_value = IdentityData(
        provider="google",
        provider_user_id="123",
    )

    service.identity_repo.get_by_provider.return_value = object()

    with pytest.raises(BadRequest):
        await service.attach_identity(
            1,
            "password",
            {},
        )


# --------------------------------------------------
# detach identity
# --------------------------------------------------


@pytest.mark.asyncio
async def test_detach_identity_not_found(service):
    service.identity_repo.count_for_user.return_value = 2
    service.identity_repo.get.return_value = None

    with pytest.raises(NotFound):
        await service.detach_identity(
            1,
            uuid.uuid4(),
        )


@pytest.mark.asyncio
async def test_detach_last_identity_should_fail(service):
    service.identity_repo.count_for_user.return_value = 1

    with pytest.raises(BadRequest):
        await service.detach_identity(
            1,
            uuid.uuid4(),
        )


# --------------------------------------------------
# issue tokens
# --------------------------------------------------


@pytest.mark.asyncio
async def test_issue_tokens(service):
    service._access.strategy.create.return_value = "access"
    service._refresh.strategy.create.return_value = "refresh"

    tokens = await service._issue_tokens(
        123,
        uuid.uuid4(),
    )

    assert tokens.access_token == "access"
    assert tokens.refresh_token == "refresh"

    assert service._access.strategy.create.await_count == 1
    assert service._refresh.strategy.create.await_count == 1




# --------------------------------------------------
# refresh
# --------------------------------------------------


@pytest.mark.asyncio
async def test_refresh_disabled(service):
    service._refresh = None

    with pytest.raises(DisabledFeature):
        await service.refresh("token")


@pytest.mark.asyncio
async def test_refresh_token_revoked(service):
    payload = SimpleNamespace(
        sub="1",
        session_id=None,
    )

    service._refresh.strategy.verify.return_value = payload
    service._refresh.strategy.is_revoked.return_value = True

    with pytest.raises(TokenRevoked):
        await service.refresh("token")


@pytest.mark.asyncio
async def test_refresh_session_revoked(service):
    payload = SimpleNamespace(
        sub="1",
        session_id=uuid.uuid4(),
    )

    service._refresh.strategy.verify.return_value = payload
    service._refresh.strategy.is_revoked.return_value = False

    service.session_repo.get.return_value = None

    with pytest.raises(SessionRevoked):
        await service.refresh("token")


@pytest.mark.asyncio
async def test_refresh_rotates_token(service):
    payload = SimpleNamespace(
        sub="1",
        session_id=None,
    )

    service._refresh.strategy.verify.return_value = payload
    service._refresh.strategy.is_revoked.return_value = False

    service._issue_tokens = AsyncMock(return_value="tokens")

    await service.refresh("old-token")

    service._refresh.strategy.revoke.assert_awaited_once_with("old-token")


# --------------------------------------------------
# logout
# --------------------------------------------------


@pytest.mark.asyncio
async def test_logout(service):
    session_id = uuid.uuid4()

    service._access.strategy.verify.return_value = SimpleNamespace(
        session_id=session_id
    )

    await service.logout(
        "access",
        "refresh",
    )

    service._access.strategy.revoke.assert_awaited_once_with("access")

    service._refresh.strategy.revoke.assert_awaited_once_with("refresh")

    service.session_repo.revoke.assert_awaited_once_with(session_id)


# --------------------------------------------------
# security context
# --------------------------------------------------


@pytest.mark.asyncio
async def test_security_context_token_revoked(service):
    payload = SimpleNamespace(
        sub="1",
        scopes=set(),
        session_id=None,
    )

    service._access.strategy.verify.return_value = payload
    service._access.strategy.is_revoked.return_value = True

    with pytest.raises(TokenRevoked):
        await service.get_security_context("token")


@pytest.mark.asyncio
async def test_security_context_session_revoked(service):
    payload = SimpleNamespace(
        sub="1",
        scopes=set(),
        session_id=uuid.uuid4(),
    )

    service._access.strategy.verify.return_value = payload
    service._access.strategy.is_revoked.return_value = False

    service.session_repo.get.return_value = SimpleNamespace(is_active=False)

    with pytest.raises(SessionRevoked):
        await service.get_security_context("token")


@pytest.mark.asyncio
async def test_security_context_merges_permissions(
    service,
):
    payload = SimpleNamespace(
        sub="1",
        scopes={"a", "b"},
        session_id=None,
    )

    service._access.strategy.verify.return_value = payload
    service._access.strategy.is_revoked.return_value = False

    service.permission_repo.permissions_for.return_value = {
        "b",
        "c",
    }

    service.role_repo.roles_for.return_value = [
        SimpleNamespace(name="admin"),
        SimpleNamespace(name="staff"),
    ]

    ctx = await service.get_security_context("token")

    assert ctx.permissions == {
        "a",
        "b",
        "c",
    }

    assert ctx.roles == [
        "admin",
        "staff",
    ]


# --------------------------------------------------
# properties
# --------------------------------------------------


def test_properties(service):
    assert service.access_strategy is service._access.strategy
    assert service.refresh_strategy is service._refresh.strategy
    assert service.access_transport is service._access.transport
    assert service.refresh_transport is service._refresh.transport
