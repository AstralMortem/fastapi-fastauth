# Authorization (RBAC)

Users have roles, roles have permissions, and a user can have extra permissions. They are loaded on every request, so changes work at once.

## Setup

```python
from fastauth.contrib.sqlalchemy.models import (
    BasePermissionMixin,
    BaseRoleMixin,
    BaseRolePermissionRelMixin,
    BaseUserExtraPermissionMixin,
    BaseUserRoleRelMixin,
    BaseUUIDUserMixin,
    RelatedUUIDUserMixin,
)
from fastauth.contrib.sqlalchemy.repositories import SAPermissionRepository, SARoleRepository

class RolePermission(BaseRolePermissionRelMixin, Base):
    pass

class UserRole(RelatedUUIDUserMixin, BaseUserRoleRelMixin[uuid.UUID], Base):
    pass

class UserPermission(RelatedUUIDUserMixin, BaseUserExtraPermissionMixin[uuid.UUID], Base):
    pass

class Permission(BasePermissionMixin, Base):
    pass

class Role(BaseRoleMixin, Base):
    permissions: Mapped[list[Permission]] = relationship(secondary=RolePermission.__table__)

class User(BaseUUIDUserMixin, Base):
    ...
    roles: Mapped[list[Role]] = relationship(secondary=UserRole.__table__)
    # optional
    extra_permissions: Mapped[list[Permission]] = relationship(secondary=UserPermission.__table__)

class RoleRepository(SARoleRepository):
    model = Role
    user_model = User

class PermissionRepository(SAPermissionRepository):
    model = Permission
    user_model = User
    role_model = Role

async def get_auth_service(db: SessionDep):
    return AuthService(
        settings,
        UserRepository(db),
        roles=RoleRepository(db),
        permissions=PermissionRepository(db),
    )
```

## Protect routes

```python
@app.delete("/users/{user_id}")
async def delete_user(user_id: uuid.UUID, ctx=security.require_role("admin", "owner")):
    ...  # one of the roles is enough

@app.post("/articles")
async def create_article(ctx=security.require_permission("article:create")):
    ...

@app.post("/publish")
async def publish(ctx=security.require_permission("article:edit", "article:publish")):
    ...  # both are required, pass any_of=True if one is enough
```

## Wildcards

```python
class WildcardMatcher:
    def matches(self, granted: str, required: str) -> bool:
        return granted == required or (
            granted.endswith(":*") and required.startswith(granted[:-1])
        )

security.require_permission("article:create", matcher=WildcardMatcher())
```

## Permissions for one token

`service.login(credentials, scopes=["report:read"])` adds permissions to the issued tokens only. They survive a refresh.
