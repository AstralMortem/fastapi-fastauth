import types
from types import SimpleNamespace

import pytest

from fastauth.providers.oauth import (
    BaseOAuthProvider,
    create_oauth_provider,
)
from httpx_oauth.oauth2 import GetAccessTokenError
from httpx_oauth.exceptions import GetProfileError
from fastauth.exceptions import DisabledFeature


class FakeOAuth:
    name = "google"

    def __init__(self, client_id, client_secret):
        self.client_id = client_id
        self.client_secret = client_secret

    async def get_authorization_url(self, **kwargs):
        return "https://provider/auth"

    async def get_access_token(self, code, redirect_uri):
        return {
            "access_token": "access-token",
            "refresh_token": "refresh-token",
        }

    async def get_id_email(self, token):
        return ("123", "user@example.com")

    async def get_profile(self, token):
        return {
            "name": "John",
            "picture": "avatar.jpg",
        }


@pytest.fixture
def oauth_settings():
    return SimpleNamespace(
        CLIENT_ID="client-id",
        CLIENT_SECRET="client-secret",
        INCLUDE_FIELDS_IN_METADATA=["name"],
    )


@pytest.fixture
def config(oauth_settings):
    return SimpleNamespace(
        OAUTH_PROVIDERS={
            "google": oauth_settings,
        }
    )


@pytest.fixture
def provider(config):
    return create_oauth_provider(FakeOAuth, config)  # type: ignore


# Test


def test_init_success(provider):
    assert provider.provider_name == "google"
    assert provider.client.client_id == "client-id"


def test_init_missing_provider_config():
    config = SimpleNamespace(OAUTH_PROVIDERS={})

    with pytest.raises(DisabledFeature):
        create_oauth_provider(FakeOAuth, config)


@pytest.mark.asyncio
async def test_challenge(provider):
    ctx = SimpleNamespace(
        redirect_uri="https://app/callback",
        state="xyz",
        scopes=["openid"],
    )

    url = await provider.challenge(ctx)

    assert url == "https://provider/auth"


@pytest.mark.asyncio
async def test_challenge_requires_context(provider):
    with pytest.raises(DisabledFeature):
        await provider.challenge()


@pytest.mark.asyncio
async def test_authenticate_success(provider):
    credentials = SimpleNamespace(
        code="code",
        redirect_uri="https://app/callback",
    )

    identity = await provider.authenticate(credentials)

    assert identity.provider == "google"
    assert identity.provider_user_id == "123"

    assert identity.metadata == {
        "email": "user@example.com",
        "access_token": "access-token",
        "refresh_token": "refresh-token",
        "name": "John",
    }


@pytest.mark.asyncio
async def test_authenticate_missing_email(provider):
    async def get_id_email(token):
        return ("123", None)

    provider.client.get_id_email = get_id_email

    credentials = SimpleNamespace(
        code="code",
        redirect_uri="https://callback",
    )

    with pytest.raises(DisabledFeature):
        await provider.authenticate(credentials)


@pytest.mark.asyncio
async def test_access_token_error(provider):
    async def get_access_token(*args, **kwargs):
        raise GetAccessTokenError("")

    provider.client.get_access_token = get_access_token

    credentials = SimpleNamespace(
        code="bad",
        redirect_uri="https://callback",
    )

    with pytest.raises(DisabledFeature):
        await provider.authenticate(credentials)


@pytest.mark.asyncio
async def test_profile_loading_disabled(config):
    config.OAUTH_PROVIDERS["google"].INCLUDE_FIELDS_IN_METADATA = []

    provider = create_oauth_provider(FakeOAuth, config)

    credentials = SimpleNamespace(
        code="code",
        redirect_uri="https://callback",
    )

    identity = await provider.authenticate(credentials)

    assert identity.metadata == {
        "email": "user@example.com",
        "access_token": "access-token",
        "refresh_token": "refresh-token",
    }


@pytest.mark.asyncio
async def test_profile_error(provider):
    async def get_profile(token):
        raise GetProfileError()

    provider.client.get_profile = get_profile

    credentials = SimpleNamespace(
        code="code",
        redirect_uri="https://callback",
    )

    with pytest.raises(Exception):
        await provider.authenticate(credentials)


def test_get_default_scopes(config):
    module_name = "fake_oauth_module"

    module = types.ModuleType(module_name)
    module.BASE_SCOPES = ["openid", "email"]

    import sys

    sys.modules[module_name] = module

    class OAuth(FakeOAuth):
        __module__ = module_name

    provider = create_oauth_provider(OAuth, config)

    assert provider._get_default_scopes() == [
        "openid",
        "email",
    ]


def test_create_oauth_provider(config):
    provider = create_oauth_provider(FakeOAuth, config)

    assert isinstance(provider, BaseOAuthProvider)
    assert provider.provider_name == "google"
    assert provider.client.__class__ is FakeOAuth
