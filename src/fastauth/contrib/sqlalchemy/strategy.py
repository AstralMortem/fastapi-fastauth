from typing import Generic
import secrets
import hashlib
from fastauth.core.token import TokenPayload
from fastauth.core.entities import PK
from fastauth.core.exceptions import InvalidToken
from fastauth.utils.time import is_expired
from .repositories import SATokenRepository


class SAStrategy(Generic[PK]):
    def __init__(self, repo: SATokenRepository):
        self._repo = repo

    def _hash(self, token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    async def create(self, payload: TokenPayload[PK]) -> str:
        token = secrets.token_urlsafe(32)
        await self._repo.create(
            {
                "id": payload.jti,
                "user_id": payload.sub,
                "session_id": payload.session_id,
                "token_hash": self._hash(token),
                "type": payload.type,
                "expires_at": payload.exp,
                "data": {"scopes": payload.scopes, "claims": payload.claims},
            }
        )
        return token

    async def verify(self, token: str) -> TokenPayload[PK]:
        row = await self._repo.get_by_token_hash(self._hash(token))
        if row is None or not row.is_active or is_expired(row.expires_at):
            raise InvalidToken()

        return TokenPayload(
            sub=row.user_id,
            type=row.type,
            jti=row.id,
            exp=row.expires_at,
            session_id=row.session_id,
            **row.data,
        )

    async def revoke(self, token: str) -> None:
        await self._repo.revoke(self._hash(token))

    async def is_revoked(self, token: str) -> bool:
        row = await self._repo.get_by_token_hash(self._hash(token))
        return row is None or not row.is_active
