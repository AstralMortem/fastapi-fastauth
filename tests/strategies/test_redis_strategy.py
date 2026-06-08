from datetime import datetime, timedelta, timezone
import json
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from fastauth.exceptions import InvalidToken
from fastauth.strategies.redis import RedisStrategy
from fastauth.types.dto import TokenPayload


@pytest.fixture
def redis():
    return AsyncMock()


@pytest.fixture
def config():
    return SimpleNamespace(
        REDIS_TOKEN_MAX_AGE=3600,
    )


@pytest.fixture
def strategy(redis, config):
    return RedisStrategy(
        config=config,
        client=redis,
        prefix="token:",
    )


@pytest.fixture
def payload():
    return TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        session_id=uuid.uuid4(),
        scopes=["users.read"],
    )


# ============================================================
# _key
# ============================================================


def test_key_generation(strategy):
    assert strategy._key("abc") == "token:abc"


def test_custom_prefix(redis, config):
    strategy = RedisStrategy(
        config=config,
        client=redis,
        prefix="auth:",
    )

    assert strategy._key("abc") == "auth:abc"


# ============================================================
# create
# ============================================================


@pytest.mark.asyncio
async def test_create_without_exp_uses_default_ttl(
    strategy,
    redis,
    payload,
):
    token = await strategy.create(payload)

    assert isinstance(token, str)
    assert token

    redis.setex.assert_awaited_once()

    _, ttl, _ = redis.setex.await_args.args

    assert ttl == 3600


@pytest.mark.asyncio
async def test_create_with_exp_uses_payload_ttl(
    strategy,
    redis,
):
    payload = TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        exp=datetime.now(timezone.utc) + timedelta(minutes=10),
    )

    await strategy.create(payload)

    _, ttl, _ = redis.setex.await_args.args

    assert 590 <= ttl <= 600


@pytest.mark.asyncio
async def test_create_serializes_payload(
    strategy,
    redis,
    payload,
):
    await strategy.create(payload)

    key, ttl, raw = redis.setex.await_args.args

    assert key.startswith("token:")
    assert ttl == 3600

    data = json.loads(raw)

    assert data["sub"] == payload.sub
    assert data["jti"] == str(payload.jti)
    assert data["session_id"] == str(payload.session_id)
    assert data["scopes"] == payload.scopes


@pytest.mark.asyncio
async def test_create_with_no_session_id(
    strategy,
    redis,
):
    payload = TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        session_id=None,
    )

    await strategy.create(payload)

    _, _, raw = redis.setex.await_args.args

    data = json.loads(raw)

    assert data["session_id"] is None


@pytest.mark.asyncio
async def test_create_expired_payload_negative_ttl(
    strategy,
    redis,
):
    payload = TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        exp=datetime.now(timezone.utc) - timedelta(seconds=5),
    )

    await strategy.create(payload)

    _, ttl, _ = redis.setex.await_args.args

    assert ttl < 0


# ============================================================
# verify
# ============================================================


@pytest.mark.asyncio
async def test_verify_success(strategy, redis, payload):
    redis.get.return_value = json.dumps(
        {
            "sub": payload.sub,
            "jti": str(payload.jti),
            "session_id": str(payload.session_id),
            "scopes": payload.scopes,
        }
    )

    verified = await strategy.verify("token")

    assert verified.sub == payload.sub
    assert verified.jti == payload.jti
    assert verified.session_id == payload.session_id
    assert verified.scopes == payload.scopes


@pytest.mark.asyncio
async def test_verify_without_scopes(strategy, redis):
    jti = uuid.uuid4()

    redis.get.return_value = json.dumps(
        {
            "sub": "123",
            "jti": str(jti),
        }
    )

    verified = await strategy.verify("token")

    assert verified.scopes == []


@pytest.mark.asyncio
async def test_verify_missing_token(strategy, redis):
    redis.get.return_value = None

    with pytest.raises(InvalidToken):
        await strategy.verify("token")


@pytest.mark.asyncio
async def test_verify_empty_token(strategy, redis):
    redis.get.return_value = ""

    with pytest.raises(InvalidToken):
        await strategy.verify("token")


@pytest.mark.asyncio
async def test_verify_invalid_json(strategy, redis):
    redis.get.return_value = "not-json"

    with pytest.raises(json.JSONDecodeError):
        await strategy.verify("token")


@pytest.mark.asyncio
async def test_verify_invalid_uuid(strategy, redis):
    redis.get.return_value = json.dumps(
        {
            "sub": "123",
            "jti": "not-a-uuid",
        }
    )

    with pytest.raises(ValueError):
        await strategy.verify("token")


@pytest.mark.asyncio
async def test_verify_missing_sub(strategy, redis):
    redis.get.return_value = json.dumps(
        {
            "jti": str(uuid.uuid4()),
        }
    )

    with pytest.raises(KeyError):
        await strategy.verify("token")


@pytest.mark.asyncio
async def test_verify_none_session_id_bug(
    strategy,
    redis,
):
    redis.get.return_value = json.dumps(
        {
            "sub": "123",
            "jti": str(uuid.uuid4()),
            "session_id": None,
        }
    )

    # documents current implementation bug
    with pytest.raises(TypeError):
        await strategy.verify("token")


# ============================================================
# roundtrip
# ============================================================


@pytest.mark.asyncio
async def test_create_verify_roundtrip(
    strategy,
    redis,
    payload,
):
    await strategy.create(payload)

    _, _, raw = redis.setex.await_args.args

    redis.get.return_value = raw

    verified = await strategy.verify("token")

    assert verified.sub == payload.sub
    assert verified.jti == payload.jti
    assert verified.session_id == payload.session_id
    assert verified.scopes == payload.scopes


# ============================================================
# revoke
# ============================================================


@pytest.mark.asyncio
async def test_revoke(strategy, redis):
    await strategy.revoke("abc")

    redis.delete.assert_awaited_once_with("token:abc")


# ============================================================
# is_revoked
# ============================================================


@pytest.mark.asyncio
async def test_is_revoked_true(strategy, redis):
    redis.exists.return_value = 0

    assert await strategy.is_revoked("abc") is True


@pytest.mark.asyncio
async def test_is_revoked_false(strategy, redis):
    redis.exists.return_value = 1

    assert await strategy.is_revoked("abc") is False


@pytest.mark.asyncio
async def test_is_revoked_with_large_exists_value(
    strategy,
    redis,
):
    redis.exists.return_value = 5

    assert await strategy.is_revoked("abc") is False
