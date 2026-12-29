from typing import Callable, Awaitable, Generic
from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse
from .conf import FastAuthSettings
from .services.auth import AuthService
from .ports.transport import TokenTransport
from .utils.di import inject_signature
from .core.exceptions import AuthenticationError, AuthorizationError
from .core.context import SecurityContext
from .core.entities import UserT, PK
from .core.token import IssuedTokens
from .ports.permissions import PermissionMatcher
from .integration.hooks import HookRegistry
from .transports.body import BodyTransport


class FastAuth(Generic[UserT, PK]):
    def __init__(
        self,
        settings: FastAuthSettings,
        auth_service_dep: Callable[[FastAuthSettings, HookRegistry], AuthService],
        *,
        transports: TokenTransport | tuple[TokenTransport, TokenTransport],
        hooks: type[HookRegistry] = HookRegistry,
    ):
        self.settings = settings
        self._hooks_registry = hooks()
        self.auth_service_dep = self._build_callable(auth_service_dep)

        if isinstance(transports, tuple):
            self._access_transport, self._refresh_transport = transports
        else:
            self._access_transport = transports
            self._refresh_transport = None

    def _build_callable(self, service_dep: Callable):
        service_dep = inject_signature(service_dep, FastAuthSettings, self.settings)
        service_dep = inject_signature(service_dep, HookRegistry, self._hooks_registry)
        return service_dep

    def authenticated(self) -> Depends:
        async def dep(
            request: Request, svc: AuthService = Depends(self.auth_service_dep)
        ):
            token = await self._access_transport.extract(request)
            if not token:
                raise AuthenticationError()
            return await svc.get_security_context(token)

        return Depends(dep)

    def current_user(
        self, get_user: Callable[[SecurityContext[PK]], Awaitable[UserT]]
    ) -> Depends:
        async def dep(ctx: SecurityContext[PK] = self.authenticated()):
            return await get_user(ctx)

        return Depends(dep)

    def require_role(self, *roles: str) -> Depends:
        async def dep(ctx: SecurityContext[PK] = self.authenticated()):
            if not any(r in ctx.roles for r in roles):
                raise AuthorizationError()
            return ctx

        return Depends(dep)

    def require_permission(
        self, perm: str, matcher: PermissionMatcher | None = None
    ) -> Depends:
        async def dep(ctx: SecurityContext[PK] = self.authenticated()):
            if matcher:
                granted = any(matcher.matches(p, perm) for p in ctx.permissions)
            else:
                granted = perm in ctx.permissions
            if not granted:
                raise AuthorizationError()
            return ctx

        return Depends(dep)

    async def login_response(self, tokens: IssuedTokens) -> Response:
        """Deliver tokens through the transports, in the body unless they are cookies"""
        body = {"token_type": "bearer"}
        if self._access_transport.in_body:
            body["access_token"] = tokens.access_token
        if tokens.refresh_token and (
            self._refresh_transport is None or self._refresh_transport.in_body
        ):
            body["refresh_token"] = tokens.refresh_token

        response = JSONResponse(body, headers={"Cache-Control": "no-store"})
        await self._access_transport.attach(response, tokens.access_token)
        if self._refresh_transport and tokens.refresh_token:
            await self._refresh_transport.attach(response, tokens.refresh_token)
        return response

    async def logout_response(self) -> Response:
        response = Response(status_code=204)
        await self._access_transport.clear(response)
        if self._refresh_transport:
            await self._refresh_transport.clear(response)
        return response

    async def extract_refresh_token(self, request: Request) -> str | None:
        transport = self._refresh_transport or BodyTransport("refresh_token")
        return await transport.extract(request)

    @property
    def Service(self) -> AuthService:
        return Depends(self.auth_service_dep)

    @property
    def hooks(self):
        return self._hooks_registry
