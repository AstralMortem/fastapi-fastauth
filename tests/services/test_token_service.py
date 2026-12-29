# tests/test_token_service.py

import uuid
from unittest.mock import AsyncMock

import pytest

from fastauth.services.token import (
    TokenConfig,
    TokenService,
)
from fastauth.core.exceptions import DisabledFeature, InvalidToken
from fastauth.core.token import TokenPayload


@pytest.fixture
def access_strategy():
    strategy = AsyncMock()
    strategy.create.return_value = "access-token"
    strategy.verify.return_value = TokenPayload(sub=1)
    strategy.is_revoked.return_value = False
    return strategy


@pytest.fixture
def refresh_strategy():
    strategy = AsyncMock()
    strategy.create.return_value = "refresh-token"
    strategy.verify.return_value = TokenPayload(sub=1, type="refresh")
    strategy.is_revoked.return_value = False
    return strategy


@pytest.fixture
def service(access_strategy, refresh_strategy):
    return TokenService(
        access=TokenConfig(
            strategy=access_strategy,
            lifetime=900,
        ),
        refresh=TokenConfig(
            strategy=refresh_strategy,
            lifetime=3600,
        ),
    )


@pytest.mark.asyncio
async def test_issue_access_and_refresh(
    service,
    access_strategy,
    refresh_strategy,
):
    user_id = 123
    session_id = uuid.uuid4()

    result = await service.issue(
        user_id=user_id,
        session_id=session_id,
        extra_scopes=["admin"],
        extra_claims={"foo": "bar"},
    )

    assert result.access_token == "access-token"
    assert result.refresh_token == "refresh-token"

    assert result.access_payload.sub == user_id
    assert result.access_payload.session_id == session_id
    assert result.access_payload.scopes == ["admin"]
    assert result.access_payload.claims == {"foo": "bar"}

    access_strategy.create.assert_awaited_once()
    refresh_strategy.create.assert_awaited_once()


@pytest.mark.asyncio
async def test_issue_access_only(access_strategy):
    service = TokenService(
        access=TokenConfig(
            strategy=access_strategy,
            lifetime=900,
        )
    )

    result = await service.issue(user_id=1)

    assert result.access_token == "access-token"
    assert result.refresh_token is None
    assert result.refresh_payload is None

    access_strategy.create.assert_awaited_once()


@pytest.mark.asyncio
async def test_verify_access(service, access_strategy):
    result = await service.verify_access("token")

    assert result.type == "access"

    access_strategy.verify.assert_awaited_once_with("token")


@pytest.mark.asyncio
async def test_verify_refresh(service, refresh_strategy):
    result = await service.verify_refresh("refresh")

    assert result.type == "refresh"

    refresh_strategy.verify.assert_awaited_once_with("refresh")


@pytest.mark.asyncio
async def test_revoke_access(service, access_strategy):
    await service.revoke_access("token")

    access_strategy.revoke.assert_awaited_once_with("token")


@pytest.mark.asyncio
async def test_revoke_refresh(service, refresh_strategy):
    await service.revoke_refresh("refresh")

    refresh_strategy.revoke.assert_awaited_once_with("refresh")


@pytest.mark.asyncio
async def test_is_access_revoked(service, access_strategy):
    access_strategy.is_revoked.return_value = True

    assert await service.is_access_revoked("token") is True

    access_strategy.is_revoked.assert_awaited_once_with("token")


@pytest.mark.asyncio
async def test_is_refresh_revoked(service, refresh_strategy):
    refresh_strategy.is_revoked.return_value = True

    result = await service.is_refresh_revoked("refresh")

    assert result is True

    refresh_strategy.is_revoked.assert_awaited_once_with("refresh")


@pytest.mark.asyncio
async def test_token_types_are_not_interchangeable(
    service, access_strategy, refresh_strategy
):
    access_strategy.verify.return_value = TokenPayload(sub=1, type="refresh")
    refresh_strategy.verify.return_value = TokenPayload(sub=1, type="access")

    with pytest.raises(InvalidToken):
        await service.verify_access("token")
    with pytest.raises(InvalidToken):
        await service.verify_refresh("token")


def test_has_refresh_true(service):
    assert service.has_refresh is True


def test_has_refresh_false(access_strategy):
    service = TokenService(
        access=TokenConfig(
            strategy=access_strategy,
            lifetime=900,
        )
    )

    assert service.has_refresh is False


def test_access_lifetime(service):
    assert service.access_lifetime == 900


def test_refresh_lifetime(service):
    assert service.refresh_lifetime == 3600


def test_refresh_lifetime_none(access_strategy):
    service = TokenService(
        access=TokenConfig(
            strategy=access_strategy,
            lifetime=900,
        )
    )

    assert service.refresh_lifetime is None


@pytest.mark.asyncio
async def test_verify_refresh_disabled(access_strategy):
    service = TokenService(
        access=TokenConfig(
            strategy=access_strategy,
            lifetime=900,
        )
    )

    with pytest.raises(DisabledFeature):
        await service.verify_refresh("token")


@pytest.mark.asyncio
async def test_revoke_refresh_disabled(access_strategy):
    service = TokenService(
        access=TokenConfig(
            strategy=access_strategy,
            lifetime=900,
        )
    )

    with pytest.raises(DisabledFeature):
        await service.revoke_refresh("token")


@pytest.mark.asyncio
async def test_is_refresh_revoked_disabled(access_strategy):
    service = TokenService(
        access=TokenConfig(
            strategy=access_strategy,
            lifetime=900,
        )
    )

    with pytest.raises(DisabledFeature):
        await service.is_refresh_revoked("token")
