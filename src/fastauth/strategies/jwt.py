from datetime import datetime, timezone
from typing import Any
import uuid

import jwt

from ..conf import FastAuthSettings
from ..core.exceptions import InvalidToken, TokenExpired
from ..core.token import TokenPayload


class JWTStrategy:
    """Stateless tokens. They cannot be revoked one by one, use sessions for that."""

    revocable = False

    def __init__(
        self,
        settings: FastAuthSettings,
        extra_claims: dict[str, Any] | None = None,
        validators: dict[str, Any] | None = None,
    ):
        """
        :param extra_claims: added to every token, for example {"iss": "my-app"}
        :param validators: claims every token must have, with these exact values
        """
        self._key = settings.SECRET_KEY.get_secret_value()
        self._algorithm = settings.JWT_ALGORITHM
        self._extra_claims = extra_claims or {}
        self._validators = validators or {}

    async def create(self, payload: TokenPayload) -> str:
        raw = {
            **payload.claims,
            **self._extra_claims,
            "sub": str(payload.sub),
            "type": payload.type,
            "jti": str(payload.jti),
            "iat": payload.iat,
            "exp": payload.exp,
            "session_id": str(payload.session_id) if payload.session_id else None,
            "scopes": payload.scopes,
        }
        raw = {k: v for k, v in raw.items() if v is not None}
        return jwt.encode(raw, self._key, algorithm=self._algorithm)

    async def verify(self, token: str) -> TokenPayload:
        try:
            return self._decode(token)
        except jwt.ExpiredSignatureError as e:
            # The payload lets logout close the session of an expired token
            raise TokenExpired(payload=self._decode(token, verify_exp=False)) from e
        except (jwt.PyJWTError, KeyError, ValueError) as e:
            raise InvalidToken() from e

    async def revoke(self, token: str) -> None:
        return None

    def _decode(self, token: str, verify_exp: bool = True) -> TokenPayload:
        raw = jwt.decode(
            token,
            self._key,
            [self._algorithm],
            # "aud" is an ordinary claim here, check it with validators
            options={
                "require": ["exp", "sub", "jti"],
                "verify_exp": verify_exp,
                "verify_aud": False,
            },
        )
        for claim, value in self._validators.items():
            if raw.get(claim) != value:
                raise InvalidToken()

        session_id = raw.pop("session_id", None)
        iat = raw.pop("iat", None)
        return TokenPayload(
            sub=raw.pop("sub"),
            type=raw.pop("type", ""),
            jti=uuid.UUID(raw.pop("jti")),
            iat=datetime.fromtimestamp(iat, tz=timezone.utc) if iat else None,
            exp=datetime.fromtimestamp(raw.pop("exp"), tz=timezone.utc),
            session_id=uuid.UUID(session_id) if session_id else None,
            scopes=raw.pop("scopes", []),
            claims={k: v for k, v in raw.items() if k not in self._extra_claims},
        )
