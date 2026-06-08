from fastauth.types.dto import IdentityData

from ..types import BaseAuthProvider
from ..conf import BaseFastAuthSettings
from ..types.strategy import BaseTokenStrategy
from typing import Protocol


class MagicLinkCredentials(Protocol):
    token: str


class MagicLinkProvider(BaseAuthProvider):
    provider_name = "magic_link"

    def __init__(self, config: BaseFastAuthSettings, token_strategy: BaseTokenStrategy):
        self.config = config
        self._strategy = token_strategy

    async def authenticate(self, credentials: MagicLinkCredentials) -> IdentityData:
        payload = await self._strategy.verify(credentials.token)
        await self._strategy.revoke(credentials.token)

        return IdentityData(
            provider=self.provider_name,
            provider_user_id=payload.sub,
            metadata={"claims": payload.claims},
        )
