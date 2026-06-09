# tests/test_identity_service.py

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from fastauth.services.identity import IdentityService
from fastauth.core.identity import IdentityData
from fastauth.core.exceptions import (
    AuthorizationError,
    UserNotFound,
    DisabledFeature,
    BadRequest,
    IdentityNotFound,
)


@pytest.fixture
def user_repo():
    return AsyncMock()


@pytest.fixture
def identity_repo():
    return AsyncMock()


@pytest.fixture
def service(user_repo, identity_repo):
    return IdentityService(
        user_repo=user_repo,
        identity_repo=identity_repo,
    )


@pytest.fixture
def identity_data():
    return IdentityData(
        provider="google",
        provider_user_id="123",
        meta_data={"email": "test@example.com"},
    )


@pytest.mark.asyncio
async def test_resolve_existing_identity(
    service,
    user_repo,
    identity_repo,
    identity_data,
):
    identity = SimpleNamespace(
        user_id=1,
        provider="google",
        provider_user_id="123",
    )
    user = SimpleNamespace(id=1)

    identity_repo.get_by_provider.return_value = identity
    identity_repo.update.return_value = identity
    user_repo.get.return_value = user

    result_user, result_identity, created = await service.resolve_user(
        identity_data,
        AsyncMock(),
    )

    assert result_user is user
    assert result_identity is identity
    assert created is False


@pytest.mark.asyncio
async def test_resolve_existing_identity_updates_metadata(
    service,
    user_repo,
    identity_repo,
    identity_data,
):
    identity = SimpleNamespace(user_id=1)
    updated_identity = SimpleNamespace(
        user_id=1,
        meta_data=identity_data.meta_data,
    )
    user = SimpleNamespace(id=1)

    identity_repo.get_by_provider.return_value = identity
    identity_repo.update.return_value = updated_identity
    user_repo.get.return_value = user

    _, result_identity, _ = await service.resolve_user(
        identity_data,
        AsyncMock(),
    )

    assert result_identity is updated_identity

    identity_repo.update.assert_awaited_once_with(
        identity,
        {"meta_data": identity_data.meta_data},
    )


@pytest.mark.asyncio
async def test_resolve_existing_identity_user_missing(
    service,
    user_repo,
    identity_repo,
    identity_data,
):
    identity_repo.get_by_provider.return_value = SimpleNamespace(user_id=1)
    user_repo.get.return_value = None

    with pytest.raises(UserNotFound):
        await service.resolve_user(identity_data, AsyncMock())


@pytest.mark.asyncio
async def test_resolve_user_autoregister_disabled(
    service,
    identity_repo,
    identity_data,
):
    identity_repo.get_by_provider.return_value = None

    with pytest.raises(UserNotFound):
        await service.resolve_user(identity_data, AsyncMock())


@pytest.mark.asyncio
async def test_resolve_user_autoregister_enabled(
    user_repo,
    identity_repo,
    identity_data,
):
    service = IdentityService(
        user_repo=user_repo,
        identity_repo=identity_repo,
        autoregister=True,
    )

    user = SimpleNamespace(id=1)
    identity = SimpleNamespace(id=10)

    create_user = AsyncMock(return_value=user)

    identity_repo.get_by_provider.return_value = None
    identity_repo.create.return_value = identity

    result_user, result_identity, created = await service.resolve_user(
        identity_data,
        create_user,
    )

    assert result_user is user
    assert result_identity is identity
    assert created is True

    create_user.assert_awaited_once_with(identity_data)
    identity_repo.create.assert_awaited_once()


@pytest.mark.asyncio
async def test_resolve_user_autoregister_without_callback(
    user_repo,
    identity_repo,
    identity_data,
):
    service = IdentityService(
        user_repo=user_repo,
        identity_repo=identity_repo,
        autoregister=True,
    )

    identity_repo.get_by_provider.return_value = None

    with pytest.raises(DisabledFeature):
        await service.resolve_user(identity_data, None)


@pytest.mark.asyncio
async def test_attach(
    service,
    identity_repo,
    identity_data,
):
    identity = SimpleNamespace(id=1)

    identity_repo.get_by_provider.return_value = None
    identity_repo.create.return_value = identity

    result = await service.attach(
        user_id=1,
        identity_data=identity_data,
    )

    assert result is identity

    identity_repo.create.assert_awaited_once()


@pytest.mark.asyncio
async def test_attach_existing_identity(
    service,
    identity_repo,
    identity_data,
):
    identity_repo.get_by_provider.return_value = SimpleNamespace(id=1)

    with pytest.raises(BadRequest):
        await service.attach(
            user_id=1,
            identity_data=identity_data,
        )


@pytest.mark.asyncio
async def test_detach_last_identity(
    service,
    identity_repo,
):
    identity_repo.count_for_user.return_value = 1

    with pytest.raises(BadRequest):
        await service.detach(1, "identity-id")


@pytest.mark.asyncio
async def test_detach_identity_not_found(
    service,
    identity_repo,
):
    identity_repo.count_for_user.return_value = 2
    identity_repo.get.return_value = None

    with pytest.raises(IdentityNotFound):
        await service.detach(1, "identity-id")


@pytest.mark.asyncio
async def test_detach_wrong_owner(
    service,
    identity_repo,
):
    identity_repo.count_for_user.return_value = 2
    identity_repo.get.return_value = SimpleNamespace(
        user_id=999
    )

    with pytest.raises(AuthorizationError):
        await service.detach(1, "identity-id")


@pytest.mark.asyncio
async def test_detach_success(
    service,
    identity_repo,
):
    identity = SimpleNamespace(user_id=1)

    identity_repo.count_for_user.return_value = 2
    identity_repo.get.return_value = identity

    await service.detach(1, "identity-id")

    identity_repo.delete.assert_awaited_once_with(identity)


@pytest.mark.asyncio
async def test_list_for_user(
    service,
    identity_repo,
):
    identities = [
        SimpleNamespace(id=1),
        SimpleNamespace(id=2),
    ]

    identity_repo.list_for_user.return_value = identities

    result = await service.list_for_user(1)

    assert result == identities

    identity_repo.list_for_user.assert_awaited_once_with(1)


@pytest.mark.asyncio
async def test_get_by_provider(
    service,
    identity_repo,
):
    identity = SimpleNamespace(id=1)

    identity_repo.get_by_provider.return_value = identity

    result = await service.get_by_provider(
        "google",
        "123",
    )

    assert result is identity


@pytest.mark.asyncio
async def test_get_by_provider_not_found(
    service,
    identity_repo,
):
    identity_repo.get_by_provider.return_value = None

    with pytest.raises(IdentityNotFound):
        await service.get_by_provider(
            "google",
            "123",
        )