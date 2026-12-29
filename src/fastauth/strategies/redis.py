import hashlib
import json
import secrets
import uuid

from ..core.exceptions import InvalidToken
from ..core.token import TokenPayload
from ..utils.time import now

try:
    from redis.asyncio import Redis
except ImportError as e:
    raise ImportError(
        "Redis not installed please run: pip install fastapi-fastauth[redis]"
    ) from e


class RedisStrategy:
    revocable = True

    def __init__(self, client: Redis, prefix: str = "fastauth:"):
        self._client = client
        self._prefix = prefix

    def _key(self, token: str) -> str:
        return self._prefix + hashlib.sha256(token.encode()).hexdigest()

    async def create(self, payload: TokenPayload) -> str:
        token = secrets.token_urlsafe(32)
        ttl = (
            max(1, int((payload.exp - now()).total_seconds())) if payload.exp else None
        )
        data = {
            "sub": str(payload.sub),
            "type": payload.type,
            "jti": str(payload.jti),
            "session_id": str(payload.session_id) if payload.session_id else None,
            "scopes": payload.scopes,
            "claims": payload.claims,
        }
        await self._client.set(self._key(token), json.dumps(data), ex=ttl)
        return token

    async def verify(self, token: str) -> TokenPayload:
        raw = await self._client.get(self._key(token))
        if not raw:
            raise InvalidToken()
        data = json.loads(raw)
        session_id = data.pop("session_id")
        return TokenPayload(
            jti=uuid.UUID(data.pop("jti")),
            session_id=uuid.UUID(session_id) if session_id else None,
            **data,
        )

    async def revoke(self, token: str) -> None:
        await self._client.delete(self._key(token))
