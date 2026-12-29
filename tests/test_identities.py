from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from httpx_oauth.exceptions import GetProfileError
from httpx_oauth.oauth2 import GetAccessTokenError

from fastauth import FastAuthSettings
from fastauth.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    BadRequest,
    DisabledFeature,
    IdentityNotFound,
    UserNotFound,
)
from fastauth.core.identity import IdentityData
from fastauth.providers.oauth import OAuthCredentials, OAuthProvider
from fastauth.services.identity import IdentityService

data = IdentityData("google", "123", {"email": "test@example.com"})


def make_service(**settings):
    users, identities = AsyncMock(), AsyncMock()
    identities.get_by_provider.return_value = None
    users.get_by_field.return_value = None
    settings = FastAuthSettings(SECRET_KEY="x" * 32, **settings)
    return IdentityService(settings, users, identities), users, identities


@pytest.mark.asyncio
async def test_existing_identity_updates_metadata():
    service, users, identities = make_service()
    identities.get_by_provider.return_value = identity = SimpleNamespace(user_id=1)
    user, _, created = await service.resolve_user(data)
    assert user is users.get.return_value and created is False
    identities.update.assert_awaited_once_with(identity, {"meta_data": data.meta_data})

    users.get.return_value = None
    with pytest.raises(UserNotFound):
        await service.resolve_user(data)


@pytest.mark.asyncio
async def test_autoregister():
    service, *_ = make_service()
    with pytest.raises(UserNotFound):
        await service.resolve_user(data)

    service, users, identities = make_service(AUTOREGISTER_USER=True)
    _, _, created = await service.resolve_user(data)
    assert created is True
    payload = users.create.await_args.args[0]
    assert payload["email"] == "test@example.com"
    assert payload["hashed_password"].startswith("$argon2")

    create_user = AsyncMock()
    user, *_ = await service.resolve_user(data, create_user)
    assert user is create_user.return_value

    with pytest.raises(DisabledFeature):
        await service.resolve_user(IdentityData("google", "123"))


@pytest.mark.asyncio
async def test_existing_email_is_not_taken_over():
    service, users, _ = make_service(AUTOREGISTER_USER=True)
    users.get_by_field.return_value = SimpleNamespace(id=1)
    with pytest.raises(BadRequest):
        await service.resolve_user(data)

    service, users, _ = make_service(OAUTH_ASSOCIATE_BY_EMAIL=True)
    users.get_by_field.return_value = existing = SimpleNamespace(id=1)
    user, _, created = await service.resolve_user(data)
    assert user is existing and created is False


@pytest.mark.asyncio
async def test_attach():
    service, _, identities = make_service()
    await service.attach(1, data)
    assert identities.create.await_args.args[0]["user_id"] == 1

    identities.get_by_provider.return_value = SimpleNamespace(id=1)
    with pytest.raises(BadRequest):
        await service.attach(1, data)


@pytest.mark.asyncio
async def test_detach():
    service, _, identities = make_service()
    no_password = SimpleNamespace(id=1, hashed_password=None)
    with_password = SimpleNamespace(id=1, hashed_password="x")
    identities.get.return_value = identity = SimpleNamespace(user_id=1)

    identities.count_for_user.return_value = 1
    with pytest.raises(BadRequest):
        await service.detach(no_password, "id")
    await service.detach(with_password, "id")
    identities.delete.assert_awaited_once_with(identity)

    identities.count_for_user.return_value = 2
    await service.detach(no_password, "id")

    with pytest.raises(AuthorizationError):
        await service.detach(SimpleNamespace(id=2), "id")
    identities.get.return_value = None
    with pytest.raises(IdentityNotFound):
        await service.detach(with_password, "id")


def make_client(**kw):
    client = AsyncMock()
    client.name = "google"
    client.get_access_token.return_value = {"access_token": "a", "refresh_token": "r"}
    client.get_id_email.return_value = ("123", "user@example.com")
    client.get_profile.return_value = {"name": "John", "picture": "x"}
    client.configure_mock(**kw)
    return client


credentials = OAuthCredentials("code", "https://app/callback")


@pytest.mark.asyncio
async def test_oauth_provider():
    provider = OAuthProvider(make_client(), include_fields=["name"])
    result = await provider.authenticate(credentials)
    assert (result.provider, result.provider_user_id) == ("google", "123")
    assert result.meta_data == {
        "email": "user@example.com",
        "access_token": "a",
        "refresh_token": "r",
        "name": "John",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client",
    [
        {"get_access_token.side_effect": GetAccessTokenError("")},
        {"get_profile.side_effect": GetProfileError()},
        {"get_id_email.return_value": ("123", None)},
    ],
)
async def test_oauth_provider_errors(client):
    provider = OAuthProvider(make_client(**client), include_fields=["name"])
    with pytest.raises(AuthenticationError):
        await provider.authenticate(credentials)
