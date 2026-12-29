from typing import Generic
import uuid
from ..core.token import TokenPayload
from ..core.context import Principal, SecurityContext
from ..core.entities import UserT, PK
from ..ports.permissions import PermissionMatcher
from ..ports.repositories import RoleRepository, PermissionRepository


class AuthorizationService(Generic[UserT, PK]):
    def __init__(
        self, role_repo: RoleRepository[PK], permission_repo: PermissionRepository[PK]
    ):
        self._role_repo = role_repo
        self._permission_repo = permission_repo

    async def get_roles(self, user_id: PK) -> frozenset[str]:
        return await self._role_repo.roles_for(user_id)

    async def get_permissions(self, user_id: PK) -> frozenset[str]:
        return await self._permission_repo.permissions_for(user_id)

    async def build_security_context(
        self, payload: TokenPayload[PK], session_id: uuid.UUID | None = None
    ) -> SecurityContext[PK]:
        user_id = payload.sub
        # Not gathered: repositories share one AsyncSession, which is not concurrency safe
        roles = await self.get_roles(user_id)
        permissions = await self.get_permissions(user_id)

        all_permissions = frozenset(payload.scopes) | permissions
        return SecurityContext(
            Principal(id=user_id),
            session_id=session_id,
            permissions=all_permissions,
            roles=roles,
        )

    def check_permission(
        self,
        ctx: SecurityContext,
        permission: str,
        matcher: PermissionMatcher | None = None,
    ) -> bool:
        if matcher is not None:
            return any(matcher.matches(p, permission) for p in ctx.permissions)
        return permission in ctx.permissions

    def check_roles(self, ctx: SecurityContext, *roles: str) -> bool:
        return any(r in ctx.roles for r in roles)
