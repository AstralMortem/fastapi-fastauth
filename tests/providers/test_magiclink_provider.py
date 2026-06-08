from types import SimpleNamespace
from unittest.mock import AsyncMock
import pytest
from fastauth.types.dto import IdentityData
from fastauth.providers.magic_link import MagicLinkProvider


class Credentials:
    def __init__(self, token: str):
        self.token = token


@pytest.fixture
def config():
    return SimpleNamespace()


@pytest.fixture
def strategy():
    return AsyncMock()


@pytest.fixture
def provider(config, strategy):
    return MagicLinkProvider(
        config=config,
        token_strategy=strategy,
    )


@pytest.mark.asyncio
async def test_authenticate_success(provider, strategy):
    payload = SimpleNamespace(
        sub="user@example.com",
        claims={"role": "admin"},
    )

    strategy.verify.return_value = payload

    result = await provider.authenticate(Credentials(token="magic-token"))

    assert result == IdentityData(
        provider="magic_link",
        provider_user_id="user@example.com",
        metadata={"claims": {"role": "admin"}},
    )

    strategy.verify.assert_awaited_once_with("magic-token")
    strategy.revoke.assert_awaited_once_with("magic-token")


@pytest.mark.asyncio
async def test_authenticate_calls_revoke_after_verify(provider, strategy):
    payload = SimpleNamespace(
        sub="123",
        claims={},
    )

    strategy.verify.return_value = payload

    await provider.authenticate(Credentials(token="token"))

    assert strategy.verify.await_count == 1
    assert strategy.revoke.await_count == 1


@pytest.mark.asyncio
async def test_authenticate_verify_error_propagates(provider, strategy):
    strategy.verify.side_effect = ValueError("invalid token")

    with pytest.raises(ValueError, match="invalid token"):
        await provider.authenticate(Credentials(token="bad-token"))

    strategy.revoke.assert_not_called()


@pytest.mark.asyncio
async def test_authenticate_revoke_error_propagates(provider, strategy):
    payload = SimpleNamespace(
        sub="123",
        claims={},
    )

    strategy.verify.return_value = payload
    strategy.revoke.side_effect = RuntimeError("revoke failed")

    with pytest.raises(RuntimeError, match="revoke failed"):
        await provider.authenticate(Credentials(token="token"))

    strategy.verify.assert_awaited_once_with("token")
    strategy.revoke.assert_awaited_once_with("token")
