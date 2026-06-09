from typing import Callable, Generic
import secrets
import hashlib
from fastauth.core.token import TokenPayload
from fastauth.core.entities import PK
from fastauth.core.exceptions import InvalidToken
from .repositories import SATokenRepository


class SAStrategy(Generic[PK]):
    def __init__(self, repo: SATokenRepository[PK]):
        self._repo = repo

    def _hash(self, token: str) -> str:
        return hashlib.sha256(token)

    def _generator(self):
        return secrets.token_urlsafe(32)

    async def create(self, payload: TokenPayload[PK]) -> str:
        token = self._generator()
        token_hash = self._hash(token)

        await self._repo.create(
            {
                "id": payload.jti,
                "user_id": payload.sub,
                "session_id": payload.session_id,
                "token_hash": token_hash,
            }
        )
        return token

    async def verify(self, token: str) -> TokenPayload[PK]:
        token_hash = self._hash(token)
        token = await self._repo.get_by_token_hash(token_hash)
        if not token or not token.is_active:
            raise InvalidToken()

        return TokenPayload(
            sub=token.user_id, jti=token.id, session_id=token.session_id
        )

    async def revoke(self, token: str) -> None:
        token_hash = self._hash(token)
        await self._repo.revoke(token_hash)

    async def is_revoked(self, token: str):
        token_hash = self._hash(token)
        token = await self._repo.get_by_token_hash(token_hash)
        return token is None or not token.is_active
