from typing import Any, Callable, Generic

from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse

from .conf import FastAuthSettings
from .core.context import SecurityContext
from .core.entities import PK, UserT
from .core.exceptions import AuthenticationError, AuthorizationError
from .core.token import IssuedTokens
from .hooks import HookRegistry
from .ports.permissions import PermissionMatcher
from .ports.transport import TokenTransport
from .services.account import AccountService
from .services.auth import AuthService
from .services.two_factor import TwoFactorService
from .transports.body import BodyTransport
from .transports.cookie import CookieTransport


class FastAuth(Generic[UserT, PK]):
    def __init__(
        self,
        settings: FastAuthSettings,
        get_auth_service: Callable[..., Any],
        transport: TokenTransport,
        refresh_transport: TokenTransport | None = None,
    ):
        """
        :param get_auth_service: FastAPI dependency that returns AuthService
        :param refresh_transport: a cookie if transport is a cookie, otherwise the
            "refresh_token" field of the JSON body
        """
        self.settings = settings
        self.hooks = HookRegistry()
        self.transport = transport
        if refresh_transport is None:
            refresh_transport = (
                CookieTransport(settings, refresh=True)
                if isinstance(transport, CookieTransport)
                else BodyTransport("refresh_token")
            )
        self.refresh_transport = refresh_transport

        async def service_dep(service: AuthService = Depends(get_auth_service)):
            service.hooks = self.hooks
            return service

        async def account_dep(service: AuthService = Depends(service_dep)):
            return AccountService(service)

        async def two_factor_dep(service: AuthService = Depends(service_dep)):
            return TwoFactorService(service)

        self._service_dep = service_dep
        self._two_factor_dep = two_factor_dep
        self._account_dep = account_dep

    @property
    def Service(self) -> AuthService:
        return Depends(self._service_dep)

    @property
    def Account(self) -> AccountService:
        return Depends(self._account_dep)

    @property
    def TwoFactor(self) -> TwoFactorService:
        return Depends(self._two_factor_dep)

    def authenticated(self) -> SecurityContext[PK]:
        """Any valid access token. Does not load the user, see current_user()"""

        async def dep(
            request: Request,
            service: AuthService = self.Service,
            _=Depends(self.transport.scheme),  # only for the OpenAPI docs
        ):
            token = await self.transport.extract(request)
            if not token:
                raise AuthenticationError()
            return await service.get_security_context(token)

        return Depends(dep)

    def current_user(self) -> UserT:
        """The user from the database, rejects inactive users"""

        async def dep(
            ctx: SecurityContext[PK] = self.authenticated(),
            service: AuthService = self.Service,
        ):
            return await service.get_user(ctx.principal.id)

        return Depends(dep)

    def require_role(self, *roles: str) -> SecurityContext[PK]:
        """At least one of the roles"""

        async def dep(ctx: SecurityContext[PK] = self.authenticated()):
            if ctx.roles.isdisjoint(roles):
                raise AuthorizationError()
            return ctx

        return Depends(dep)

    def require_permission(
        self,
        *permissions: str,
        any_of: bool = False,
        matcher: PermissionMatcher | None = None,
    ) -> SecurityContext[PK]:
        """All of the permissions, or at least one with any_of=True"""

        def has(ctx: SecurityContext[PK], required: str) -> bool:
            if matcher is None:
                return required in ctx.permissions
            return any(matcher.matches(p, required) for p in ctx.permissions)

        async def dep(ctx: SecurityContext[PK] = self.authenticated()):
            if not (any if any_of else all)(has(ctx, p) for p in permissions):
                raise AuthorizationError()
            return ctx

        return Depends(dep)

    async def login_response(self, tokens: IssuedTokens) -> Response:
        """Tokens go to the JSON body, except those the transport puts in cookies"""
        body = {"token_type": "bearer"}
        if self.transport.in_body:
            body["access_token"] = tokens.access_token
        if tokens.refresh_token and self.refresh_transport.in_body:
            body["refresh_token"] = tokens.refresh_token

        response = JSONResponse(body, headers={"Cache-Control": "no-store"})
        await self.transport.attach(response, tokens.access_token)
        if tokens.refresh_token:
            await self.refresh_transport.attach(response, tokens.refresh_token)
        return response

    async def logout_response(self) -> Response:
        response = Response(status_code=204)
        await self.transport.clear(response)
        await self.refresh_transport.clear(response)
        return response
