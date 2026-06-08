from abc import ABC, abstractmethod
from .dto import TokenPayload


class BaseTokenStrategy(ABC):
    @abstractmethod
    async def create(self, payload: TokenPayload) -> str:
        """Convert payload to str token"""
        raise NotImplementedError

    @abstractmethod
    async def verify(self, token: str) -> TokenPayload:
        """Convert string token to payload"""
        raise NotImplementedError

    async def revoke(self, token: str) -> None:
        """Revokes and invalidate token"""
        raise NotImplementedError

    async def is_revoked(self, token: str) -> bool:
        return False
