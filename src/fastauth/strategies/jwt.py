from datetime import datetime, timezone
import uuid
import jwt
from pydantic import SecretStr
from typing import Any, Callable, Generic
from ..conf import JWTSettings
from ..core.token import TokenPayload
from ..core.entities import PK
from ..core.exceptions import InvalidToken, TokenExpired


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
        session_id = uuid.UUID(raw.pop("session_id")) if "session_id" in raw else None

        return TokenPayload(
            sub=sub,
            jti=jti,
            iat=iat,
            exp=exp,
            session_id=session_id,
            scopes=raw.pop("scopes", []),
            claims={k: v for k, v in raw.items() if k not in self._extra_claims},
        )

    async def create(self, payload: TokenPayload[PK]) -> str:
        data = {
            "jti": str(payload.jti),
            "sub": str(payload.sub),
            "iat": payload.iat.timestamp() if payload.iat else None,
            "exp": payload.exp.timestamp() if payload.exp else None,
            "scopes": payload.scopes,
            **payload.claims,
            **self._extra_claims,
        }

        return jwt.encode(
            {k: v for k, v in data.items() if v is not None},
            key=self._get_key(),
            algorithm=self.settings.JWT_ALGORITHM,
        )

    async def verify(self, token: str) -> TokenPayload:
        try:
            data = jwt.decode(
                token, self._get_key(), algorithms=[self.settings.JWT_ALGORITHM]
            )
            self._validate_payload(data)
            return self._build_token_payload(data)
        except jwt.ExpiredSignatureError as e:
            err = TokenExpired()
            payload = jwt.decode(
                token,
                self._get_key(),
                algorithms=[self.settings.JWT_ALGORITHM],
                options={"verify_exp": False},
            )
            setattr(err, "payload", payload)
            raise err from e
        except jwt.PyJWTError as e:
            raise InvalidToken(str(e)) from e

    async def revoke(self, token: str) -> None:
        return None
