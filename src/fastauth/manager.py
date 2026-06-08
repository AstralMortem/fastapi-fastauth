from typing import Callable
from fastapi import Depends, Request
from .types.dto import SecurityContext
from .types.policies import PermissionMatcher
from .conf import BaseFastAuthSettings
from .service import BaseAuthService
from .exceptions import AuthenticationError, AuthorizationError, UserNotFound


class FastAuth:
    def __init__(self, config: BaseFastAuthSettings, *, service: Callable):
        self.config = config
        self.service_dep = service


    def current_user(self):
        async def dep(
            request: Request, service: BaseAuthService = Depends(self.service_dep)
        ):
            token = await service.access_transport.extract(request)
            if not token:
                raise AuthenticationError()
            ctx = await service.get_security_context(token)
            user = service.user_repo.get(ctx.user_id)
            if user is None:
                raise UserNotFound()
            return user
        return dep

    def authenticated(self):
        async def dep(
            request: Request, service: BaseAuthService = Depends(self.service_dep)
        ):
            token = await service.access_transport.extract(request)
            if not token:
                raise AuthenticationError()
            return await service.get_security_context(token)

        return dep

    def require_permission(
        self, permission: str, matcher: PermissionMatcher | None = None
    ):
        auth = self.authenticated()

        async def dependency(ctx: SecurityContext = Depends(auth)):
            if matcher:
                granted = any(matcher.matches(p, permission) for p in ctx.permissions)
            else:
                granted = permission in ctx.permissions
            if not granted:
                raise AuthorizationError()
            return ctx

        return dependency

    def require_role(self, *roles: str):
        auth = self.authenticated()

        async def dependency(ctx: SecurityContext = Depends(auth)) -> SecurityContext:
            if not any(r in ctx.roles for r in roles):
                raise AuthorizationError()
            return ctx

        return dependency

    # def require_policy(self, policy: Policy):
    #     auth = self.authenticated()

    #     async def dep(ctx: SecurityContext = Depends(auth)) -> SecurityContext:
    #         auth_ctx = AuthorizationContext(principal=ctx.principal, permission="")
    #         if not await policy.check(auth_ctx):
    #             raise AuthorizationError()
    #         return ctx

    #     return dep

    @property
    def Service(self) -> BaseAuthService:
        return Depends(self.service_dep)
