from datetime import datetime, timedelta, timezone
import uuid

import jwt
import pytest
from pydantic import SecretStr

from fastauth.conf import JWTSettings
from fastauth.core.token import TokenPayload
from fastauth.core.exceptions import InvalidToken, TokenExpired
from fastauth.strategies.jwt import JWTStrategy

pytestmark = pytest.mark.filterwarnings("ignore::jwt.InsecureKeyLengthWarning")


@pytest.fixture
def settings():
    return JWTSettings(
        JWT_SECRET_KEY="super-secret",
        JWT_ALGORITHM="HS256",
    )


@pytest.fixture
def payload():
    now = datetime.now(timezone.utc)

    return TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        iat=now,
        exp=now + timedelta(minutes=5),
        session_id=uuid.uuid4(),
        scopes=["read", "write"],
        claims={"foo": "bar"},
    )


@pytest.mark.asyncio
async def test_create_and_verify_roundtrip(settings, payload):
    strategy = JWTStrategy(settings)

    token = await strategy.create(payload)
    decoded = await strategy.verify(token)

    assert decoded.sub == payload.sub
    assert decoded.jti == payload.jti
    assert decoded.session_id == payload.session_id
    assert decoded.scopes == payload.scopes
    assert decoded.claims["foo"] == "bar"


@pytest.mark.asyncio
async def test_sub_coerce_callback(settings, payload):
    strategy = JWTStrategy(
        settings,
        sub_coerce_callback=int,
    )

    token = await strategy.create(payload)

    decoded = await strategy.verify(token)

    assert decoded.sub == 123
    assert isinstance(decoded.sub, int)


@pytest.mark.asyncio
async def test_extra_claims_added_to_token(settings, payload):
    strategy = JWTStrategy(
        settings,
        extra_claims={"claim": "api"},
    )

    token = await strategy.create(payload)

    raw = jwt.decode(
        token,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithms=[settings.JWT_ALGORITHM],
    )

    assert raw["claim"] == "api"


@pytest.mark.asyncio
async def test_validator_success(settings, payload):
    strategy = JWTStrategy(
        settings,
        validators={"claim": "api"},
        extra_claims={"claim": "api"},
    )

    token = await strategy.create(payload)

    decoded = await strategy.verify(token)

    assert decoded.sub == payload.sub


@pytest.mark.asyncio
async def test_validator_missing_claim(settings, payload):
    strategy = JWTStrategy(
        settings,
        validators={"claim": "api"},
    )

    token = await strategy.create(payload)

    with pytest.raises(InvalidToken):
        strategy._validate_payload(
            jwt.decode(
                token,
                settings.JWT_SECRET_KEY.get_secret_value(),
                algorithms=[settings.JWT_ALGORITHM],
                options={"verify_exp": False},
            )
        )


@pytest.mark.asyncio
async def test_validator_invalid_value(settings, payload):
    strategy = JWTStrategy(
        settings,
        validators={"claim": "mobile"},
        extra_claims={"claim": "api"},
    )

    token = await strategy.create(payload)

    with pytest.raises(InvalidToken):
        strategy._validate_payload(
            jwt.decode(
                token,
                settings.JWT_SECRET_KEY.get_secret_value(),
                algorithms=[settings.JWT_ALGORITHM],
                options={"verify_exp": False},
            )
        )


@pytest.mark.asyncio
async def test_invalid_signature(settings, payload):
    strategy = JWTStrategy(settings)

    token = await strategy.create(payload)

    other_settings = JWTSettings(
        JWT_SECRET_KEY="different-secret",
        JWT_ALGORITHM="HS256",
    )

    other_strategy = JWTStrategy(other_settings)

    with pytest.raises(InvalidToken):
        await other_strategy.verify(token)


@pytest.mark.asyncio
async def test_expired_token(settings):
    now = datetime.now(timezone.utc)

    payload = TokenPayload(
        sub="123",
        jti=uuid.uuid4(),
        iat=now - timedelta(hours=1),
        exp=now - timedelta(minutes=1),
        session_id=uuid.uuid4(),
        scopes=[],
        claims={},
    )

    strategy = JWTStrategy(settings)

    token = await strategy.create(payload)

    with pytest.raises(TokenExpired) as exc:
        await strategy.verify(token)

    assert exc.value.payload.sub == "123"
    assert exc.value.payload.jti == payload.jti


def test_get_key_with_secretstr():
    settings = JWTSettings(
        JWT_SECRET_KEY=SecretStr("secret-value"),
        JWT_ALGORITHM="HS256",
    )

    strategy = JWTStrategy(settings)

    assert strategy._get_key() == "secret-value"


@pytest.mark.asyncio
async def test_revoke_returns_none(settings):
    strategy = JWTStrategy(settings)

    result = await strategy.revoke("token")

    assert result is None
