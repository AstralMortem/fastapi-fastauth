from datetime import datetime, timedelta, timezone
import uuid
import warnings
import jwt
import pytest
from pydantic import SecretStr
from types import SimpleNamespace

from fastauth.exceptions import (
    InvalidToken,
    TokenExpired,
)
from fastauth.strategies.jwt import JWTStrategy
from fastauth.types.dto import TokenPayload


pytestmark = pytest.mark.filterwarnings("ignore::jwt.InsecureKeyLengthWarning")


@pytest.fixture
def config():
    return SimpleNamespace(
        JWT_SECRET_KEY="super-secret",
        JWT_ALGORITHM="HS256",
    )


@pytest.fixture
def strategy(config):
    return JWTStrategy(
        config=config,
        token_type="access",
    )


@pytest.fixture
def payload():
    now = datetime.now(timezone.utc)

    return TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        iat=now,
        exp=now + timedelta(hours=1),
        session_id=uuid.uuid4(),
        scopes=["users.read"],
        claims={"foo": "bar"},
    )


# ============================================================
# _get_key
# ============================================================


def test_get_key_plain_string(config):
    strategy = JWTStrategy(config)

    assert strategy._get_key() == "super-secret"


def test_get_key_missing_secret():
    config = SimpleNamespace(
        JWT_SECRET_KEY=None,
        JWT_ALGORITHM="HS256",
    )

    strategy = JWTStrategy(config)

    with pytest.raises(
        ValueError,
        match="JWT_SECRET_KEY not set",
    ):
        strategy._get_key()


def test_get_key_secretstr_bug():
    config = SimpleNamespace(
        JWT_SECRET_KEY=SecretStr("secret"),
        JWT_ALGORITHM="HS256",
    )

    strategy = JWTStrategy(config)

    key = strategy._get_key()

    # documents current buggy behaviour
    assert isinstance(key, SecretStr)


# ============================================================
# create
# ============================================================


@pytest.mark.asyncio
async def test_create_returns_string(strategy, payload):
    token = await strategy.create(payload)

    assert isinstance(token, str)
    assert token


@pytest.mark.asyncio
async def test_create_contains_claims(strategy, payload, config):
    token = await strategy.create(payload)

    decoded = jwt.decode(
        token,
        config.JWT_SECRET_KEY,
        algorithms=[config.JWT_ALGORITHM],
    )

    assert decoded["sub"] == payload.sub
    assert decoded["jti"] == str(payload.jti)

    assert decoded["foo"] == "bar"

    assert decoded["token_type"] == "access"


@pytest.mark.asyncio
async def test_create_omits_none_fields(config):
    strategy = JWTStrategy(config)

    payload = TokenPayload(
        sub="123",
        scopes=[],
    )

    token = await strategy.create(payload)

    decoded = jwt.decode(
        token,
        config.JWT_SECRET_KEY,
        algorithms=[config.JWT_ALGORITHM],
    )

    assert "iat" not in decoded
    assert "exp" not in decoded
    assert "session_id" not in decoded


# ============================================================
# verify
# ============================================================


@pytest.mark.asyncio
async def test_verify_roundtrip(strategy, payload):
    token = await strategy.create(payload)

    verified = await strategy.verify(token)

    assert verified.sub == payload.sub
    assert verified.jti == payload.jti
    assert verified.session_id == payload.session_id
    assert verified.scopes == payload.scopes


@pytest.mark.asyncio
async def test_verify_without_optional_fields(config):
    strategy = JWTStrategy(config)

    payload = TokenPayload(
        sub="123",
    )

    token = await strategy.create(payload)

    verified = await strategy.verify(token)

    assert verified.sub == "123"
    assert verified.iat is None
    assert verified.exp is None
    assert verified.session_id is None
    assert verified.scopes == []


@pytest.mark.asyncio
async def test_verify_preserves_datetime_precision(
    strategy,
    payload,
):
    token = await strategy.create(payload)

    verified = await strategy.verify(token)

    assert verified.iat == payload.iat
    assert verified.exp == payload.exp


# ============================================================
# invalid token
# ============================================================


@pytest.mark.asyncio
async def test_verify_invalid_token(strategy):
    with pytest.raises(InvalidToken):
        await strategy.verify("invalid-token")


@pytest.mark.asyncio
async def test_verify_tampered_token(strategy):
    token = "abc.def.ghi"

    with pytest.raises(InvalidToken):
        await strategy.verify(token)


@pytest.mark.asyncio
async def test_verify_wrong_signature(config, payload):
    token = await JWTStrategy(
        SimpleNamespace(
            JWT_SECRET_KEY="secret1",
            JWT_ALGORITHM="HS256",
        )
    ).create(payload)

    strategy = JWTStrategy(
        SimpleNamespace(
            JWT_SECRET_KEY="secret2",
            JWT_ALGORITHM="HS256",
        )
    )

    with pytest.raises(InvalidToken):
        await strategy.verify(token)


# ============================================================
# expiration
# ============================================================


@pytest.mark.asyncio
async def test_verify_expired_token(config):
    strategy = JWTStrategy(config)

    now = datetime.now(timezone.utc)

    payload = TokenPayload(
        sub="123",
        exp=now - timedelta(seconds=1),
    )

    token = await strategy.create(payload)

    with pytest.raises(TokenExpired):
        await strategy.verify(token)


# ============================================================
# token type
# ============================================================


@pytest.mark.asyncio
async def test_verify_token_type_success(config):
    payload = TokenPayload(
        sub="123",
    )

    access_strategy = JWTStrategy(
        config,
        token_type="access",
    )

    token = await access_strategy.create(payload)

    verified = await access_strategy.verify(token)

    assert verified.sub == "123"


@pytest.mark.asyncio
async def test_verify_token_type_mismatch_bug(config):
    payload = TokenPayload(
        sub="123",
    )

    refresh_strategy = JWTStrategy(
        config,
        token_type="refresh",
    )

    access_strategy = JWTStrategy(
        config,
        token_type="access",
    )

    token = await access_strategy.create(payload)

    # documents current implementation bug
    with pytest.raises(Exception, match="Invalid token type"):
        await refresh_strategy.verify(token)


# ============================================================
# revoke
# ============================================================


@pytest.mark.asyncio
async def test_revoke_noop(strategy):
    result = await strategy.revoke("token")

    assert result is None
