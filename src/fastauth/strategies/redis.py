from datetime import datetime, timezone
import json
import uuid

from ..types.dto import TokenPayload
from ..types.strategy import BaseTokenStrategy
from ..conf import BaseFastAuthSettings
from ..exceptions import InvalidToken
import secrets

try:
    import redis.asyncio as aioredis
except ImportError as e:
    raise ImportError(
        "Redis not installed please run: pip install fastapi-fastauth[redis]"
    ) from e


class RedisStrategy(BaseTokenStrategy):
    def __init__(
        self,
        config: BaseFastAuthSettings,
        client: aioredis.Redis,
        prefix: str = "token:",
    ):
        self.config = config
        self.client = client
        self.prefix = prefix

    def _key(self, token: str):
        return f"{self.prefix}{token}"

    async def create(self, payload: TokenPayload) -> str:
        token = secrets.token_urlsafe(32)
        ttl = (
            int((payload.exp - datetime.now(timezone.utc)).total_seconds())
            if payload.exp
            else self.config.REDIS_TOKEN_MAX_AGE
        )

        await self.client.setex(
            self._key(token),
            ttl,
            json.dumps(
                {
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
        data = json.loads(raw)
        return TokenPayload(
            sub=data["sub"],
            jti=uuid.UUID(data["jti"]),
            session_id=uuid.UUID(data["session_id"]) if "session_id" in data else None,
            scopes=data.get("scopes", []),
        )

    async def revoke(self, token: str) -> None:
        await self.client.delete(self._key(token))

    async def is_revoked(self, token: str) -> bool:
        return not bool(await self.client.exists(self._key(token)))
