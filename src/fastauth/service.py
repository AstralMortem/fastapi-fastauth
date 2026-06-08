from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import timedelta, datetime, timezone

from fastapi import Request
from fastauth.conf import BaseFastAuthSettings
from fastauth.types.dto import (
    IdentityData,
    IssuedTokens,
    Principal,
    SecurityContext,
    TokenPayload,
)
from fastauth.types.provider import BaseAuthProvider
from .types.transport import BaseTokenTransport
from .types.repositories import (
    IdentityRepository,
    PermissionRepository,
    RoleRepository,
    SessionRepository,
    UserRepository,
)
from .types.generic import UserT, PK, SessionT, IdentityT
from .types.strategy import BaseTokenStrategy
from typing import Any, Generic
import uuid
from .exceptions import (
    BadRequest,
    DisabledFeature,
    NotFound,
    SessionRevoked,
    TokenRevoked,
)


@dataclass
class TokenBundle:
    strategy: BaseTokenStrategy
    transport: BaseTokenTransport
    lifetime: int = 60 * 60 * 15


class UUIDUserMixin:
    def to_user_id(self, value: Any):
        return uuid.UUID(value)


class IntUserMixin:
    def to_user_id(self, value: Any):
        return int(value)


class BaseAuthService(ABC, Generic[UserT, PK, IdentityT, SessionT]):
    def __init__(
        self,
        *,
        request: Request,
        config: BaseFastAuthSettings,
        access_token_bundle: TokenBundle,
        refresh_token_bundle: TokenBundle | None = None,
        providers: list[BaseAuthProvider],
        user_repo: UserRepository[UserT, PK],
        identity_repo: IdentityRepository[IdentityT, PK],
        session_repo: SessionRepository[SessionT] | None = None,
        role_repo: RoleRepository | None = None,
        permission_repo: PermissionRepository | None = None,
    ):
        self.request = request
        self.config = config
        self._access = access_token_bundle
        self._refresh = refresh_token_bundle
        self.providers = {p.provider_name: p for p in providers}
        self.user_repo = user_repo
        self.identity_repo = identity_repo
        self.session_repo = session_repo
        self.permission_repo = permission_repo
        self.role_repo = role_repo

    @abstractmethod
    def to_user_id(self, value: Any) -> PK:
        raise DisabledFeature(
            "You should implement converter from any type to proper user_id type"
        )

    async def login(self, credentials: Any, provider: str = "password") -> IssuedTokens:
        provider_cls = self._get_provider(provider)
        identity_data = await provider_cls.authenticate(credentials)
        user = await self._resolve_user(identity_data)
        session = await self._open_session(user)
        await self.on_before_login(user, session, provider_cls)
        tokens = await self._issue_tokens(user.id, session.id if session else None)
        await self.on_after_login(tokens, user, session)
        return tokens

    async def refresh(self, refresh_token: str) -> IssuedTokens:
        if self._refresh is None:
            raise DisabledFeature("Refresh token disabled for this server")

        payload = await self._refresh.strategy.verify(refresh_token)
        if await self._refresh.strategy.is_revoked(refresh_token):
            raise TokenRevoked("Refresh token revoked")

        session = None
        if self.session_repo and payload.session_id:
            session = await self.session_repo.get(payload.session_id)
            if not session or not session.is_active:
                raise SessionRevoked()

        # Rorate: revoke refresh
        await self.on_before_refresh(refresh_token, payload, session)
        await self._refresh.strategy.revoke(refresh_token)
        tokens = await self._issue_tokens(payload.sub, payload.session_id)
        await self.on_after_refresh(tokens)
        return tokens

    async def logout(self, access_token: str, refresh_token: str | None = None) -> None:
        payload = await self._access.strategy.verify(access_token)

        await self.on_before_logout(access_token, payload, refresh_token)
        await self._access.strategy.revoke(access_token)

        if refresh_token and self._refresh is not None:
            await self._refresh.strategy.revoke(refresh_token)

        if self.session_repo and payload.session_id:
            await self.session_repo.revoke(payload.session_id)
        await self.on_after_logout()
        return None

    async def get_security_context(self, access_token: str) -> SecurityContext:
        payload = await self._access.strategy.verify(access_token)
        if await self._access.strategy.is_revoked(access_token):
            raise TokenRevoked("Access token has been revoked")

        if self.session_repo and payload.session_id:
            session = await self.session_repo.get(payload.session_id)
            if not session or not session.is_active:
                raise SessionRevoked()

        permissions: set[str] = set(payload.scopes)
        roles: list[str] = []
        uid = self.to_user_id(payload.sub)

        if self.permission_repo:
            permissions |= await self.permission_repo.permissions_for(uid)
        if self.role_repo:
            role_objs = await self.role_repo.roles_for(uid)
            roles = [r.name for r in role_objs]

        ctx = SecurityContext[PK](
            user_id=uid,
            principal=Principal(id=payload.sub),
            session_id=payload.session_id,
            permissions=permissions,
            roles=roles,
        )
        await self.on_after_recive_sctx(ctx)
        return ctx

    async def attach_identity(
        self, user_id: PK, provider_name: str, credentials: Any
    ) -> IdentityT:
        provider = self._get_provider(provider_name)
        identity_data = await provider.authenticate(credentials)

        existing = await self.identity_repo.get_by_provider(
            identity_data.provider, identity_data.provider_user_id
        )
        if existing is not None:
            raise BadRequest("Identity already attached")

        identity = await self.identity_repo.create(
            {
                "user_id": user_id,
                "provider": identity_data.provider,
                "provider_user_id": identity_data.provider_user_id,
                "meta_data": identity_data.metadata,
                "created_at": datetime.now(timezone.utc),
            }
        )
        await self.on_after_new_identity(identity, provider)
        return identity

    async def detach_identity(self, user_id: PK, identity_id: uuid.UUID):
        identities_count = await self.identity_repo.count_for_user(user_id)
        if identities_count <= 1:
            raise BadRequest("Cannot detach last identity")
        identity = await self.identity_repo.get(identity_id)
        if identity is None:
            raise NotFound("Identity not found")
        await self.identity_repo.delete(identity)

    async def _resolve_user(self, identity_data: IdentityData) -> UserT:
        now = datetime.now(timezone.utc)

        identity = await self.identity_repo.get_by_provider(
            identity_data.provider, identity_data.provider_user_id
        )

        if identity is not None:
            if identity_data.metadata:
                await self.identity_repo.update(
                    identity, dict(meta_data=identity_data.metadata)
                )
            user = await self.user_repo.get(identity.user_id)
            if user is None:
                raise NotFound("Identity exist but user not found")
            return user

        if not self.config.AUTOREGISTER_USER:
            raise NotFound("User not found. autoregistration disabled")

        user = await self.create_user(identity_data)
        identity = await self.identity_repo.create(
            {
                "user_id": user.id,
                "provider": identity_data.provider,
                "provider_user_id": identity_data.provider_user_id,
                "meta_data": identity_data.metadata,
                "created_at": now,
            }
        )
        await self.on_after_new_identity(identity, None)
        return user

    async def _issue_tokens(self, user_id: PK | str, session_id: uuid.UUID | None):
        now = datetime.now(timezone.utc)

        access_payload = TokenPayload(
            sub=str(user_id),
            iat=now,
            exp=now + timedelta(seconds=self._access.lifetime),
            session_id=session_id,
        )
        access_token = await self._access.strategy.create(access_payload)

        refresh_token = None
        refresh_payload = None
        if self._refresh is not None:
            refresh_payload = TokenPayload(
                sub=str(user_id),
                iat=now,
                exp=now + timedelta(seconds=self._refresh.lifetime),
                session_id=session_id,
            )
            refresh_token = await self._refresh.strategy.create(refresh_payload)
        return IssuedTokens(
            access_token=access_token,
            access_payload=access_payload,
            refresh_token=refresh_token,
            refresh_payload=refresh_payload,
        )

    async def _open_session(self, user: UserT) -> SessionT | None:
        if self.session_repo is None:
            return None

        now = datetime.now(timezone.utc)
        lifetime = self._refresh.lifetime if self._refresh else self._access.lifetime
        session = await self.session_repo.create(
            dict(
                id=uuid.uuid4(),
                user_id=user.id,
                created_at=now,
                expires_at=now + timedelta(seconds=lifetime),
                is_active=True,
            )
        )
        return session

    def _get_provider(self, provider_name: str):
        try:
            return self.providers[provider_name]
        except KeyError:
            raise DisabledFeature(f"Provider with {provider_name} name, not exist")

    @property
    def access_transport(self):
        return self._access.transport

    @property
    def access_strategy(self):
        return self._access.strategy

    @property
    def refresh_transport(self):
        if self._refresh:
            return self._refresh.transport
        return None

    @property
    def refresh_strategy(self):
        if self._refresh:
            return self._refresh.strategy
        return None

    # User autoregistration is business-logic
    async def create_user(self, identity_data: IdentityData):
        raise DisabledFeature(
            f"You enabled user autocreation but not implemented create_user method in {self.__class__.__name__}"
        )

    async def on_before_login(
        self, user: UserT, session: SessionT | None, provider: BaseAuthProvider | None
    ):
        """Run befor issued tokens"""

    async def on_after_login(
        self, tokens: IssuedTokens, user: UserT, session: SessionT | None
    ):
        """Runs after issued tokens"""

    async def on_before_refresh(
        self, token: str, token_payload: TokenPayload, session: SessionT | None
    ):
        """Runs before token refreshed"""

    async def on_after_refresh(self, tokens: IssuedTokens):
        """Runs after token refreshed"""

    async def on_before_logout(
        self, access_token: str, payload: TokenPayload, refresh_token: str | None
    ):
        """Runs before logout"""

    async def on_after_logout(self):
        """Runs after logout"""

    async def on_after_recive_sctx(self, ctx: SecurityContext):
        """Runs after recived security context"""

    async def on_after_new_identity(
        self, identity: IdentityT, provider: BaseAuthProvider | None
    ):
        """Runs after created new identity"""

    async def on_after_remove_identity(
        self, identity: IdentityT, provider: BaseAuthProvider
    ):
        """Runs after detach identity"""
