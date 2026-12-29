from datetime import datetime, timezone
import uuid
from pydantic import SecretStr
from typing import Any, Callable, Generic
from ..conf import JWTSettings
from ..core.token import TokenPayload
from ..core.entities import PK
from ..core.exceptions import InvalidToken, TokenExpired
import jwt


class JWTStrategy(Generic[PK]):
    def __init__(
        self,
        settings: JWTSettings,
        sub_coerce_callback: Callable[[str], PK] | None = None,
        extra_claims: dict[str, Any] = None,
        validators: dict[str, Any] = None,
    ):
        self.settings = settings
        self._sub_coerce_callback = (
            sub_coerce_callback  # converter sub to proper PK type
        )
        self._validators = validators
        self._extra_claims = extra_claims or {}

    def _get_key(self):
        if isinstance(self.settings.JWT_SECRET_KEY, SecretStr):
            return self.settings.JWT_SECRET_KEY.get_secret_value()
        return self.settings.JWT_SECRET_KEY

    def _validate_payload(self, raw_payload: dict[str, Any]):
        if not self._validators:
            return

        for k, v in self._validators.items():
            if k not in raw_payload:
                raise InvalidToken(f"Token does not have {k} claim")
            if raw_payload[k] != v:
                raise InvalidToken(f"Token have invalid {k} claim, required: {v}")

    def _build_token_payload(self, raw: dict[str, Any]) -> TokenPayload[PK]:
        sub = raw.pop("sub")
        if self._sub_coerce_callback is not None:
            sub = self._sub_coerce_callback(sub)
        jti = uuid.UUID(raw.pop("jti"))
        iat = (
            datetime.fromtimestamp(raw.pop("iat"), tz=timezone.utc)
            if "iat" in raw
            else None
        )
        exp = (
            datetime.fromtimestamp(raw.pop("exp"), tz=timezone.utc)
            if "exp" in raw
            else None
        )
        session_id = raw.pop("session_id", None)

        return TokenPayload(
            sub=sub,
            type=raw.pop("type", ""),
            jti=jti,
            iat=iat,
            exp=exp,
            session_id=uuid.UUID(session_id) if session_id else None,
            scopes=raw.pop("scopes", []),
            claims={k: v for k, v in raw.items() if k not in self._extra_claims},
        )

    async def create(self, payload: TokenPayload[PK]) -> str:
        raw = dict(
            sub=str(payload.sub),
            type=payload.type,
            jti=str(payload.jti),
            iat=payload.iat,
            exp=payload.exp,
            session_id=str(payload.session_id) if payload.session_id else None,
            scopes=payload.scopes,
            **payload.claims,
            **self._extra_claims,
        )
        # PyJWT rejects null iat/exp
        raw = {k: v for k, v in raw.items() if v is not None}
        return jwt.encode(raw, self._get_key(), algorithm=self.settings.JWT_ALGORITHM)

    async def verify(self, token: str) -> TokenPayload[PK]:
        try:
            data = jwt.decode(token, self._get_key(), [self.settings.JWT_ALGORITHM])
            self._validate_payload(data)
            return self._build_token_payload(data)
        except jwt.ExpiredSignatureError as e:
            err = TokenExpired()
            data = jwt.decode(
                token,
                self._get_key(),
                [self.settings.JWT_ALGORITHM],
                options={"verify_exp": False},
            )
            payload = self._build_token_payload(data)
            setattr(err, "payload", payload)
            raise err from e
        except (jwt.PyJWTError, KeyError, ValueError) as e:
            raise InvalidToken(str(e)) from e

    async def revoke(self, token: str) -> None:
        return None

    async def is_revoked(self, token: str) -> bool:
        return False  # stateless, use sessions to revoke JWT tokens
