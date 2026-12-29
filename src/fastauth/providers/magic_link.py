from typing import Any, Protocol

from ..core.exceptions import InvalidToken
from ..core.identity import IdentityData
from ..core.token import TokenPayload
from ..ports.strategy import TokenStrategy
from ..utils.time import now_exp


class MagicLinkCredentials(Protocol):
    token: str


class MagicLinkProvider:
    provider_name = "magic_link"

    def __init__(self, strategy: TokenStrategy):
        if not strategy.revocable:
            raise ValueError(
                "Magic links must work only once, use a Redis or database strategy"
            )
        self._strategy = strategy

    async def create_token(self, user_id: Any, lifetime: int = 60 * 10) -> str:
        """Send this token to the user, for example by email"""
        iat, exp = now_exp(lifetime)
        return await self._strategy.create(
            TokenPayload(sub=user_id, type=self.provider_name, iat=iat, exp=exp)
        )

    async def authenticate(self, credentials: MagicLinkCredentials) -> IdentityData:
        payload = await self._strategy.verify(credentials.token)
        if payload.type != self.provider_name:
            raise InvalidToken()
        await self._strategy.revoke(credentials.token)
        return IdentityData(
            self.provider_name, str(payload.sub), payload.claims, user_id=payload.sub
        )
