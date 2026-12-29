from datetime import datetime, timezone
from typing import Callable, Generic
import uuid
from ..core.token import TokenPayload
from ..core.entities import PK
from ..conf import RedisSettings
from ..core.exceptions import InvalidToken
import orjson
import secrets

try:
    import redis.asyncio as aioredis
except ImportError as e:
    raise ImportError(
        "Redis not installed please run: pip install fastapi-fastauth[redis]"
    ) from e


class RedisStrategy(Generic[PK]):
    def __init__(
        self,
        settings: RedisSettings,
        client: aioredis.Redis,
        sub_coerce_callback: Callable[[str], PK] | None = None,
    ):
        self.settings = settings
        self.client = client
        self._sub_coerce_callback = sub_coerce_callback

    def _key(self, token: str):
        prefix = (
            self.settings.KEY_PREFIX
            if self.settings.KEY_PREFIX.endswith(":")
            else self.settings.KEY_PREFIX + ":"
        )
        return f"{prefix}{token}"

    async def create(self, payload: TokenPayload[PK]) -> str:
        token = secrets.token_urlsafe(32)
        ttl = (
            int((payload.exp - datetime.now(timezone.utc)).total_seconds())
            if payload.exp
            else self.settings.TOKEN_MAX_AGE
        )

        await self.client.setex(
            self._key(token),
            ttl,
            orjson.dumps(
                {
                    **payload.claims,
                    "type": payload.type,
                    "jti": str(payload.jti),
                    "sub": str(payload.sub),
                    "session_id": str(payload.session_id)
                    if payload.session_id
                    else None,
                    "scopes": payload.scopes,
                }
            ),
        )
        return token

    async def verify(self, token: str) -> TokenPayload:
        raw = await self.client.get(self._key(token))
        if not raw:
            raise InvalidToken()
        data = orjson.loads(raw)

        sub = data.pop("sub")
        if self._sub_coerce_callback is not None:
            sub = self._sub_coerce_callback(sub)
        jti = uuid.UUID(data.pop("jti"))
        session_id = data.pop("session_id", None)

        return TokenPayload(
            sub=sub,
            jti=jti,
            type=data.pop("type", ""),
            session_id=uuid.UUID(session_id) if session_id else None,
            scopes=data.pop("scopes", []),
            claims=data,
        )

    async def revoke(self, token: str) -> None:
        await self.client.delete(self._key(token))

    async def is_revoked(self, token: str) -> bool:
        return not bool(await self.client.exists(self._key(token)))
