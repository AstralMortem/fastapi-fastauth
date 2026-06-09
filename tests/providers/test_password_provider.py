from types import SimpleNamespace
from unittest.mock import AsyncMock
import pytest
from fastauth.ports.repositories import UserRepository
from fastauth.utils.passwords import BasePassworHasher
from fastauth.providers.password import PasswordProvider
from fastauth.core.identity import IdentityData
from fastauth.core.exceptions import AuthenticationError, UserNotFound, BadRequest


class Credentials:
    def __init__(self, login: str, password: str):
        self.login = login
        self.password = password


@pytest.fixture
def config():
    return SimpleNamespace(
        USER_LOGIN_FIELD="email",
        USER_PASSWORD_FIELD="password",
    )


@pytest.fixture
def user_repo():
    return AsyncMock(spec=UserRepository)


@pytest.fixture
def hasher():
    return AsyncMock(spec=BasePassworHasher)


@pytest.fixture
def provider(config, user_repo, hasher):
    return PasswordProvider(
        user_repo=user_repo,
        hasher=hasher,
        login_field=config.USER_LOGIN_FIELD,
        password_field=config.USER_PASSWORD_FIELD

    )


@pytest.mark.asyncio
async def test_authenticate_success(provider, user_repo, hasher):
    user = SimpleNamespace(password="hashed", id="id")

    user_repo.get_by_field.return_value = user
    hasher.check.return_value = (True, None)

    credentials = Credentials(
        login="john@example.com",
        password="secret",
    )

    result = await provider.authenticate(credentials)

    assert result == IdentityData(
        provider="password",
        provider_user_id="id",
        meta_data={
            "login": "john@example.com"
        }
    )

    user_repo.get_by_field.assert_awaited_once_with(
        "email",
        "john@example.com",
    )
    user_repo.update.assert_not_called()


@pytest.mark.asyncio
async def test_authenticate_updates_password_hash(provider, user_repo, hasher):
    user = SimpleNamespace(password="old_hash", id="id")
    updated_user = SimpleNamespace(password="new_hash", id="id")

    user_repo.get_by_field.return_value = user
    user_repo.update.return_value = updated_user
    hasher.check.return_value = (True, "new_hash")

    credentials = Credentials(
        login="john@example.com",
        password="secret",
    )

    result = await provider.authenticate(credentials)

    user_repo.update.assert_awaited_once_with(
        user,
        {"password": "new_hash"},
    )

    assert result.provider == "password"
    assert result.provider_user_id == "id"


@pytest.mark.asyncio
async def test_authenticate_user_not_found(provider, user_repo, hasher):
    user_repo.get_by_field.return_value = None

    credentials = Credentials(
        login="john@example.com",
        password="secret",
    )

    hasher.check.return_value = False, None

    with pytest.raises(AuthenticationError):
        await provider.authenticate(credentials)


@pytest.mark.asyncio
async def test_authenticate_missing_password_field(provider, user_repo):
    user = SimpleNamespace()

    user_repo.get_by_field.return_value = user

    credentials = Credentials(
        login="john@example.com",
        password="secret",
    )

    with pytest.raises(BadRequest):
        await provider.authenticate(credentials)


@pytest.mark.asyncio
async def test_authenticate_invalid_password(provider, user_repo, hasher):
    user = SimpleNamespace(password="hashed")

    user_repo.get_by_field.return_value = user
    hasher.check.return_value = (False, None)

    credentials = Credentials(
        login="john@example.com",
        password="wrong-password",
    )

    with pytest.raises(AuthenticationError):
        await provider.authenticate(credentials)

    user_repo.update.assert_not_called()
