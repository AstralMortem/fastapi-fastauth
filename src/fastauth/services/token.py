from dataclasses import dataclass
from typing import Any, Generic
import uuid
from ..ports.strategy import TokenStrategy
from ..core.token import IssuedTokens, TokenPayload
from ..core.entities import PK
from ..utils.time import now_exp
from ..core.exceptions import DisabledFeature, InvalidToken


@dataclass(slots=True)
class TokenConfig(Generic[PK]):
    strategy: TokenStrategy[PK]
    lifetime: int


class TokenService(Generic[PK]):
    def __init__(self, access: TokenConfig[PK], refresh: TokenConfig[PK] | None = None):
        self.access_config = access
        self.refresh_config = refresh

    async def issue(
        self,
        user_id: PK,
        session_id: uuid.UUID | None = None,
        extra_scopes: list[str] | None = None,
        extra_claims: dict[str, Any] | None = None,
    ) -> IssuedTokens:
        a_iat, a_exp = now_exp(self.access_config.lifetime)
        access_payload = TokenPayload(
            sub=user_id,
            iat=a_iat,
            exp=a_exp,
            session_id=session_id,
            scopes=extra_scopes or [],
            claims=extra_claims or {},
        )
        access_token = await self.access_config.strategy.create(access_payload)

        refresh_payload = None
        refresh_token = None
        if self.refresh_config is not None:
            r_iat, r_exp = now_exp(self.refresh_config.lifetime)
            refresh_payload = TokenPayload(
                sub=user_id,
                type="refresh",
                iat=r_iat,
                exp=r_exp,
                session_id=session_id,
            )
            refresh_token = await self.refresh_config.strategy.create(refresh_payload)
        return IssuedTokens(
            access_token=access_token,
            access_payload=access_payload,
            refresh_token=refresh_token,
            refresh_payload=refresh_payload,
        )

    async def verify_access(self, token: str) -> TokenPayload[PK]:
        payload = await self.access_config.strategy.verify(token)
        return self._assert_type(payload, "access")

    async def verify_refresh(self, token: str) -> TokenPayload[PK]:
        self._assert_refresh_enabled()
        payload = await self.refresh_config.strategy.verify(token)
        return self._assert_type(payload, "refresh")

    @staticmethod
    def _assert_type(payload: TokenPayload[PK], expected: str) -> TokenPayload[PK]:
        if payload.type != expected:
            raise InvalidToken(f"{expected} token required")
        return payload

    async def revoke_access(self, token: str) -> None:
        await self.access_config.strategy.revoke(token)

    async def revoke_refresh(self, token: str) -> None:
        self._assert_refresh_enabled()
        await self.refresh_config.strategy.revoke(token)

    async def is_access_revoked(self, token: str) -> bool:
        return await self.access_config.strategy.is_revoked(token)

    async def is_refresh_revoked(self, token: str) -> bool:
        self._assert_refresh_enabled()
        return await self.refresh_config.strategy.is_revoked(token)

    def _assert_refresh_enabled(self):
        if self.refresh_config is None:
            raise DisabledFeature("Refresh token is not enabled")

    @property
    def has_refresh(self) -> bool:
        return self.refresh_config is not None

    @property
    def access_lifetime(self) -> int:
        return self.access_config.lifetime

    @property
    def refresh_lifetime(self) -> int | None:
        return self.refresh_config.lifetime if self.has_refresh else None
