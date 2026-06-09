# Authorization (RBAC)

FastAuth provides a **Role-Based Access Control** system. Users can have roles; roles have permissions. Users can also have extra permissions assigned directly.

Authorization is optional — wire it in only if your application needs it.

---

## Data Model

```
User ──< UserRole >── Role ──< RolePermission >── Permission
  │
  └──< UserExtraPermission >── Permission
```

- A user can have many roles.
- A role has many permissions.
- A user can also have extra permissions outside their roles.
- `SecurityContext.permissions` is the union of all role permissions and extra permissions.

---

## Setup

### 1. Add models

Use the SQLAlchemy contrib mixins:

```python
# models.py
from fastauth.contrib.sqlalchemy.models import (
    BaseUUIDUserMixin,
    BaseRoleMixin,
    BasePermissionMixin,
    BaseUserRoleRelMixin,
    BaseRolePermissionRelMixin,
    BaseUserExtraPermissionMixin,
)
from sqlalchemy.orm import relationship

class Permission(BasePermissionMixin, Base):
    pass

class Role(BaseRoleMixin, Base):
    permissions: Mapped[list[Permission]] = relationship(
        secondary="auth_role_permission_rel"
    )

class User(BaseUUIDUserMixin, Base):
    email: Mapped[str]
    roles: Mapped[list[Role]] = relationship(secondary="auth_user_role_rel")
    extra_permissions: Mapped[list[Permission]] = relationship(
        secondary="auth_user_extra_permission_rel"
    )

class UserRoleRel(BaseUserRoleRelMixin[uuid.UUID], Base):
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )

class RolePermissionRel(BaseRolePermissionRelMixin, Base):
    pass

class UserExtraPermRel(BaseUserExtraPermissionMixin[uuid.UUID], Base):
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
```

### 2. Create repositories

```python
from fastauth.contrib.sqlalchemy.repositories import SARoleRepository, SAPermissionRepository

class RoleRepository(SARoleRepository[User, uuid.UUID, Role]):
    model = Role
    user_model = User

class PermissionRepository(SAPermissionRepository[User, uuid.UUID, Role, Permission]):
    model = Permission
    user_model = User
    role_model = Role
```

### 3. Wire up AuthorizationService

```python
from fastauth.services.authorization import AuthorizationService

authz_svc = AuthorizationService(
    role_repo=RoleRepository(session),
    permission_repo=PermissionRepository(session),
)
```

### 4. Add to AuthService

```python
AuthService(
    ...,
    authz_svc=authz_svc,   # ← add this
)
```

---

## Protecting Routes

### Require authentication only

```python
@app.get("/profile")
async def profile(ctx = security.authenticated()):
    return {"user_id": str(ctx.principal.id)}
```

### Require a role

```python
@app.delete("/users/{user_id}")
async def delete_user(
    user_id: uuid.UUID,
    ctx = security.require_role("admin"),
):
    ...
```

### Require a permission

```python
@app.post("/articles")
async def create_article(ctx = security.require_permission("articles:create")):
    ...
```

### Custom permission matcher

Implement `PermissionMatcher` to support wildcard or hierarchical permissions:

```python
from fastauth.ports.permissions import PermissionMatcher

class WildcardMatcher:
    def matches(self, granted: str, required: str) -> bool:
        if granted == "*":
            return True
        g_parts = granted.split(":")
        r_parts = required.split(":")
        return all(
            g == r or g == "*"
            for g, r in zip(g_parts, r_parts)
        )

@app.post("/articles")
async def create_article(
    ctx = security.require_permission("articles:create", matcher=WildcardMatcher()),
):
    ...
```

With `WildcardMatcher`, a user granted `"articles:*"` can access any `"articles:..."` route.

---

## Reading Context in Routes

The `SecurityContext` is available in any route that uses one of the auth dependencies:

```python
@app.get("/me/permissions")
async def my_permissions(ctx = security.authenticated()):
    return {
        "roles": list(ctx.roles),
        "permissions": list(ctx.permissions),
    }
```

---

## Checking Permissions Programmatically

Use `AuthorizationService` directly when you need imperative checks:

```python
authz = AuthorizationService(role_repo, permission_repo)

# Check a permission
allowed = authz.check_permission(ctx, "orders:read")

# Check roles
is_admin = authz.check_roles(ctx, "admin", "superuser")
```