from typing import Callable, Awaitable, Generic
from fastapi import Depends, Request
from .conf import FastAuthSettings
from .services.auth import AuthService
from .ports.transport import TokenTransport
from .utils.di import inject_signature
from .core.exceptions import AuthenticationError, AuthorizationError
from .core.context import SecurityContext
from .core.entities import UserT, PK
from .ports.permissions import PermissionMatcher
from .integration.hooks import HookRegistry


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
            token = await self.access_transport.extract(request)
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

    @property
    def Service(self) -> AuthService:
        return Depends(self.auth_service_dep)

    @property
    def hooks(self):
        return self._hooks_registry
