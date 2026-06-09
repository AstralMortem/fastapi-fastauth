from ..core.identity import IdentityData
from ..ports.strategy import TokenStrategy
from typing import Protocol


class MagicLinkCredentials(Protocol):
    token: str


class MagicLinkProvider:
    provider_name = "magic_link"

    def __init__(self, token_strategy: TokenStrategy):
        self._strategy = token_strategy

    async def authenticate(self, credentials: MagicLinkCredentials) -> IdentityData:
        payload = await self._strategy.verify(credentials.token)
        await self._strategy.revoke(credentials.token)

        return IdentityData(
            provider=self.provider_name,
            provider_user_id=payload.sub,
            meta_data={"claims": payload.claims},
        )
