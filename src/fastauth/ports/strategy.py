from typing import Protocol
from ..core.token import TokenPayload


class TokenStrategy(Protocol):
    revocable: bool  # False if revoke() cannot invalidate a token, like plain JWT

    async def create(self, payload: TokenPayload) -> str: ...

    async def verify(self, token: str) -> TokenPayload:
        """Raise InvalidToken if the token is unknown, expired or revoked"""
        ...

    async def revoke(self, token: str) -> None: ...
