# tests/test_redis_strategy.py

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock
import uuid

import orjson
import pytest

from fastauth.conf import RedisSettings
from fastauth.core.token import TokenPayload
from fastauth.core.exceptions import InvalidToken
from fastauth.strategies.redis import RedisStrategy


@pytest.fixture
def settings():
    return RedisSettings(
        KEY_PREFIX="fastauth",
        TOKEN_MAX_AGE=3600,
    )


@pytest.fixture
def redis_client():
    return AsyncMock()


@pytest.fixture
def strategy(settings, redis_client):
    return RedisStrategy(
        settings=settings,
        client=redis_client,
    )


@pytest.fixture
def payload():
    return TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        session_id=uuid.uuid4(),
        scopes=["read", "write"],
        claims={"foo": "bar"},
    )


def test_key_with_missing_colon(settings, redis_client):
    strategy = RedisStrategy(settings, redis_client)

    assert strategy._key("abc") == "fastauth:abc"


def test_key_with_existing_colon(redis_client):
    settings = RedisSettings(
        KEY_PREFIX="fastauth:",
        TOKEN_MAX_AGE=3600,
    )

    strategy = RedisStrategy(settings, redis_client)

    assert strategy._key("abc") == "fastauth:abc"


@pytest.mark.asyncio
async def test_create_uses_default_ttl(strategy, redis_client, payload):
    token = await strategy.create(payload)

    assert isinstance(token, str)

    redis_client.setex.assert_awaited_once()

    _, ttl, raw = redis_client.setex.await_args.args

    assert ttl == strategy.settings.TOKEN_MAX_AGE

    data = orjson.loads(raw)

    assert data["sub"] == "123"
    assert data["jti"] == str(payload.jti)
    assert data["session_id"] == str(payload.session_id)
    assert data["foo"] == "bar"


@pytest.mark.asyncio
async def test_create_uses_expiration_ttl(settings, redis_client):
    strategy = RedisStrategy(settings, redis_client)

    exp = datetime.now(timezone.utc) + timedelta(minutes=5)

    payload = TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        exp=exp,
        scopes=[],
        claims={},
    )

    await strategy.create(payload)

    _, ttl, _ = redis_client.setex.await_args.args

    assert 295 <= ttl <= 300


@pytest.mark.asyncio
async def test_verify_success(strategy, redis_client):
    session_id = uuid.uuid4()
    jti = uuid.uuid4()

    redis_client.get.return_value = orjson.dumps(
        {
            "sub": "123",
            "jti": str(jti),
            "session_id": str(session_id),
            "scopes": ["read"],
            "foo": "bar",
        }
    )

    result = await strategy.verify("token")

    assert result.sub == "123"
    assert result.jti == jti
    assert result.session_id == session_id
    assert result.scopes == ["read"]
    assert result.claims == {"foo": "bar"}


@pytest.mark.asyncio
async def test_verify_with_sub_coercion(settings, redis_client):
    strategy = RedisStrategy(
        settings=settings,
        client=redis_client,
        sub_coerce_callback=int,
    )

    redis_client.get.return_value = orjson.dumps(
        {
            "sub": "123",
            "jti": str(uuid.uuid4()),
            "session_id": None,
            "scopes": [],
        }
    )

    result = await strategy.verify("token")

    assert result.sub == 123
    assert isinstance(result.sub, int)


@pytest.mark.asyncio
async def test_verify_without_session_id(strategy, redis_client):
    jti = uuid.uuid4()

    redis_client.get.return_value = orjson.dumps(
        {
            "sub": "123",
            "jti": str(jti),
            "scopes": [],
        }
    )

    result = await strategy.verify("token")

    assert result.session_id is None


@pytest.mark.asyncio
async def test_verify_invalid_token(strategy, redis_client):
    redis_client.get.return_value = None

    with pytest.raises(InvalidToken):
        await strategy.verify("invalid-token")


@pytest.mark.asyncio
async def test_revoke(strategy, redis_client):
    await strategy.revoke("token")

    redis_client.delete.assert_awaited_once_with(
        strategy._key("token")
    )


@pytest.mark.asyncio
async def test_is_revoked_true(strategy, redis_client):
    redis_client.exists.return_value = 0

    assert await strategy.is_revoked("token") is True


@pytest.mark.asyncio
async def test_is_revoked_false(strategy, redis_client):
    redis_client.exists.return_value = 1

    assert await strategy.is_revoked("token") is False