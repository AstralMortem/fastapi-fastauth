import uuid
from datetime import timedelta

import jwt
import pytest

from fastauth import FastAuthSettings
from fastauth.core.exceptions import InvalidToken, TokenExpired
from fastauth.core.token import TokenPayload
from fastauth.providers.magic_link import MagicLinkCredentials, MagicLinkProvider
from fastauth.strategies.jwt import JWTStrategy
from fastauth.strategies.redis import RedisStrategy
from fastauth.utils.time import now

KEY = "test-secret-key-that-is-32-bytes-long"
settings = FastAuthSettings(SECRET_KEY=KEY)


class FakeRedis:
    def __init__(self):
        self.data, self.ttl = {}, {}

    async def set(self, key, value, ex=None):
        self.data[key], self.ttl[key] = value, ex

    async def get(self, key):
        return self.data.get(key)

    async def delete(self, key):
        self.data.pop(key, None)


def make_payload(**kw):
    defaults = {
        "sub": "123",
        "type": "refresh",
        "iat": now(),
        "exp": now() + timedelta(minutes=5),
        "session_id": uuid.uuid4(),
        "scopes": ["read"],
        # A claim must never replace a reserved field
        "claims": {"foo": "bar", "sub": "evil", "type": "access"},
    }
    return TokenPayload(**{**defaults, **kw})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "strategy",
    [JWTStrategy(settings), RedisStrategy(FakeRedis())],
    ids=["jwt", "redis"],
)
@pytest.mark.parametrize("session_id", [uuid.uuid4(), None])
async def test_roundtrip(strategy, session_id):
    payload = make_payload(session_id=session_id)
    decoded = await strategy.verify(await strategy.create(payload))
    for field in ("sub", "type", "jti", "session_id", "scopes"):
        assert getattr(decoded, field) == getattr(payload, field)
    assert decoded.claims["foo"] == "bar"

    with pytest.raises(InvalidToken):
        await strategy.verify("unknown")


@pytest.mark.asyncio
async def test_redis_revoke_and_ttl():
    redis = FakeRedis()
    strategy = RedisStrategy(redis, prefix="app:")
    token = await strategy.create(make_payload())
    [(key, ttl)] = redis.ttl.items()
    assert key.startswith("app:") and token not in key
    assert 295 <= ttl <= 300

    await strategy.revoke(token)
    with pytest.raises(InvalidToken):
        await strategy.verify(token)


@pytest.mark.asyncio
async def test_jwt_expired_token_keeps_payload():
    strategy = JWTStrategy(settings)
    payload = make_payload(exp=now() - timedelta(seconds=1))
    with pytest.raises(TokenExpired) as e:
        await strategy.verify(await strategy.create(payload))
    assert e.value.payload.session_id == payload.session_id


@pytest.mark.asyncio
async def test_jwt_validators():
    strict = JWTStrategy(settings, {"iss": "app"}, validators={"iss": "app"})
    assert await strict.verify(await strict.create(make_payload()))
    with pytest.raises(InvalidToken):
        await strict.verify(await JWTStrategy(settings).create(make_payload()))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw",
    [
        {"sub": "1", "jti": str(uuid.uuid4())},  # never expires
        {"sub": "1", "jti": "not-a-uuid", "exp": now() + timedelta(minutes=1)},
    ],
)
async def test_jwt_rejects_malformed_token(raw):
    with pytest.raises(InvalidToken):
        await JWTStrategy(settings).verify(jwt.encode(raw, KEY))


def test_short_secret_key_is_rejected():
    with pytest.raises(ValueError):
        FastAuthSettings(SECRET_KEY="short")


class Credentials(MagicLinkCredentials):
    def __init__(self, token):
        self.token = token


@pytest.mark.asyncio
async def test_magic_link_works_once():
    strategy = RedisStrategy(FakeRedis())
    provider = MagicLinkProvider(strategy)
    credentials = Credentials(await provider.create_token("123"))
    assert (await provider.authenticate(credentials)).user_id == "123"
    with pytest.raises(InvalidToken):
        await provider.authenticate(credentials)

    with pytest.raises(InvalidToken):  # an access token is not a magic link
        token = await strategy.create(make_payload(type="access"))
        await provider.authenticate(Credentials(token))


def test_magic_link_needs_revocable_strategy():
    with pytest.raises(ValueError):
        MagicLinkProvider(JWTStrategy(settings))
