from datetime import datetime, timezone
import uuid

import jwt
from pydantic import SecretStr

from ..types.dto import TokenPayload
from ..types.strategy import BaseTokenStrategy
from ..conf import BaseFastAuthSettings
from ..exceptions import InvalidToken, TokenExpired


class JWTStrategy(BaseTokenStrategy):
    def __init__(self, config: BaseFastAuthSettings, token_type: str | None = None):
        self.config = config
        self.token_type = token_type

    def _get_key(self):
        if self.config.JWT_SECRET_KEY is None:
            raise ValueError("JWT_SECRET_KEY not set in config")
        if isinstance(self.config, SecretStr):
            return self.config.JWT_SECRET_KEY.get_secret_value()
        return self.config.JWT_SECRET_KEY

    async def create(self, payload: TokenPayload) -> str:
        data = {
            "jti": str(payload.jti),
            "sub": str(payload.sub),
            "iat": payload.iat.timestamp() if payload.iat else None,
            "exp": payload.exp.timestamp() if payload.exp else None,
            "session_id": str(payload.session_id) if payload.session_id else None,
            "scopes": payload.scopes,
            "token_type": self.token_type,
            **payload.claims,
        }

        return jwt.encode(
            {k: v for k, v in data.items() if v is not None},
            key=self._get_key(),
            algorithm=self.config.JWT_ALGORITHM,
        )

    async def verify(self, token: str) -> TokenPayload:
        try:
            data = jwt.decode(
                token, self._get_key(), algorithms=[self.config.JWT_ALGORITHM]
            )
            if self.token_type and data.get("token_type", None) != self.token_type:
                raise Exception("Invalid token type")
        except jwt.ExpiredSignatureError as e:
            raise TokenExpired() from e
        except jwt.PyJWTError as e:
            raise InvalidToken(str(e)) from e

        return TokenPayload(
            sub=data["sub"],
            jti=uuid.UUID(data["jti"]),
            iat=datetime.fromtimestamp(data["iat"], tz=timezone.utc)
            if "iat" in data
            else None,
            exp=datetime.fromtimestamp(data["exp"], tz=timezone.utc)
            if "exp" in data
            else None,
            session_id=uuid.UUID(data.get("session_id"))
            if "session_id" in data
            else None,
            scopes=data.get("scopes", []),
        )

    async def revoke(self, token: str) -> None:
        return None
