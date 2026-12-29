from typing import Any, Awaitable, Callable, Generic

from ..core.entities import UserT, PK, SessionT, IdentityT
from ..core.token import IssuedTokens, TokenPayload
from ..core.identity import IdentityData
from ..ports.provider import AuthProvider
from ..core.context import Principal, SecurityContext
from ..core.exceptions import DisabledFeature, TokenExpired, TokenRevoked
from .token import TokenService
from .identity import IdentityService
from .session import SessionService
from .authorization import AuthorizationService
from ..integration.hooks import HookRegistry


class AuthService(Generic[UserT, PK, IdentityT, SessionT]):
    def __init__(
        self,
        token_svc: TokenService[PK],
        identity_svc: IdentityService[UserT, PK, IdentityT],
        session_svc: SessionService[SessionT, PK] | None = None,
        authz_svc: AuthorizationService[UserT, PK] | None = None,
        providers: list[AuthProvider] | None = None,
        hooks: HookRegistry | None = None,
    ):
        self._token_svc = token_svc
        self._identity_svc = identity_svc
        self._session_svc = session_svc
        self._authz_svc = authz_svc
        self._providers = {p.provider_name: p for p in providers} if providers else {}
        self._hooks = hooks or HookRegistry()

    async def login(
        self,
        credentials: Any,
        provider_name: str,
        *,
        extra_scopes: list[str] | None = None,
        extra_claims: dict[str, Any] | None = None,
        create_user_callback: Callable[[IdentityData], Awaitable[UserT]] | None = None,
    ) -> IssuedTokens:
        provider = self._get_provider(provider_name)
        identity_data = await provider.authenticate(credentials)
        user, identity, _ = await self._identity_svc.resolve_user(
            identity_data, create_user_callback
        )
        self._identity_svc.assert_active(user)
        session = await self._open_session(user.id)
        tokens = await self._token_svc.issue(
            user.id, session.id if session else None, extra_scopes, extra_claims
        )
        await self._hooks.emit("on_login", tokens, user, identity, session)
        return tokens

    async def logout(self, access_token: str, refresh_token: str | None = None) -> None:
        # Verify to get session_id — even expired tokens should be revocable
        # so we catch TokenExpired and extract payload anyway
        payload = await self._soft_verify_access(access_token)
        await self._token_svc.revoke_access(access_token)

        if refresh_token and self._token_svc.has_refresh:
            await self._token_svc.revoke_refresh(refresh_token)

        if self._session_svc and payload.session_id:
            await self._session_svc.revoke(payload.session_id)

        await self._hooks.emit("on_logout", payload)

    async def refresh(self, refresh_token: str) -> IssuedTokens:
        payload = await self._token_svc.verify_refresh(refresh_token)
        if await self._token_svc.is_refresh_revoked(refresh_token):
            raise TokenRevoked("Refresh token has been revoked")

        if self._session_svc and payload.session_id:
            await self._session_svc.validate(payload.session_id)

        await self._identity_svc.get_active_user(payload.sub)
        await self._token_svc.revoke_refresh(refresh_token)
        tokens = await self._token_svc.issue(
            user_id=payload.sub, session_id=payload.session_id
        )
        await self._hooks.emit("on_refresh", tokens)
        return tokens

    async def get_security_context(self, access_token: str) -> SecurityContext:
        payload = await self._token_svc.verify_access(access_token)
        if await self._token_svc.is_access_revoked(access_token):
            raise TokenRevoked("Access token has been revoked")

        if self._session_svc and payload.session_id:
            await self._session_svc.validate(payload.session_id)

        if self._authz_svc is not None:
            ctx = await self._authz_svc.build_security_context(
                payload, session_id=payload.session_id
            )
        else:
            ctx = SecurityContext(
                principal=Principal(id=payload.sub),
                session_id=payload.session_id,
                permissions=frozenset(payload.scopes),
                roles=frozenset(),
            )
        await self._hooks.emit("on_security_context", ctx)
        return ctx

    async def get_oauth_redirect_url(
        self,
        provider_name: str,
        redirect_uri: str,
        state: str | None = None,
        scopes: list[str] | None = None,
    ) -> str:
        provider = self._get_provider(provider_name)

        ctx = type(
            "Context",
            (),
            {"redirect_uri": redirect_uri, "state": state, "scopes": scopes},
        )
        url = await provider.challenge(ctx)
        if url is None:
            raise DisabledFeature(
                f"Provider {provider_name} does not support OAuth challenge"
            )
        return url

    def _get_provider(self, provider_name: str) -> AuthProvider:
        try:
            return self._providers[provider_name]
        except KeyError:
            available = list(self._providers.keys())
            raise DisabledFeature(
                f"Provider {provider_name} not found, available: {available}"
            )

    async def _open_session(self, user_id: PK) -> SessionT | None:
        if self._session_svc is None:
            return None
        return await self._session_svc.open(user_id)

    async def _soft_verify_access(self, token: str) -> TokenPayload[PK]:
        try:
            return await self._token_svc.verify_access(token)
        except TokenExpired as e:
            # Payload is attached to the exception by JWTStrategy
            # so we can still extract session_id for session revocation
            if hasattr(e, "payload") and e.payload is not None:
                return e.payload
            raise
