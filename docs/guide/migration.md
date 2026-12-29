# Migration from v1

Your tables, users and passwords stay. The setup code has to be rewritten, and users have to log in once more.

Not ready yet? Pin `fastapi-fastauth<2`, and use at least 1.1.3: in older versions tokens never expire.

## What changed

| v1 | v2 |
|----|----|
| Python 3.11 | Python 3.12 or newer |
| `fastapi-fastauth[oauth2]` | `fastapi-fastauth[oauth]` |
| `BaseAuthService` subclass | `AuthService(settings, users, ...)` |
| `UUIDMixin`, `parse_user_id` | `parse_id=uuid.UUID` (default) or `parse_id=int` |
| `on_after_login` and other methods | [`security.hooks`](hooks.md) |
| `FastAuth(settings, get_auth_service, transport)` | the same |
| `fastauth.transport` | `fastauth.transports.bearer`, `fastauth.transports.cookie` |
| `BearerTransport(settings)` | `BearerTransport()` |
| `JWTTokenStorage` | used by default |
| `set_exception_handler(app)` | `FastAuthError.register(app)` |
| `Depends(security.get_current_user())` | `security.current_user()` |
| `Depends(security.require_permission("a"))`, returns the user | `security.require_permission("a")`, returns `SecurityContext` |
| `require_any_permission(["a", "b"])` | `require_permission("a", "b", any_of=True)` |
| `require_all_permissions(["a", "b"])` | `require_permission("a", "b")` |
| `get_oauth_router(security, client)` | `OAuthProvider(client)`, see [OAuth](oauth.md) |
| Repositories commit | Repositories flush, [your session dependency commits](quickstart.md) |
| Roles and permissions are in the token | Loaded on every request |

### Hooks

| v1 method | v2 hook |
|-----------|---------|
| `on_after_register(user, request)` | `on_register(user, identity)` |
| `on_after_login(user, tokens, request)` | `on_login(tokens, user, identity, session)` |
| `on_after_access_token_refresh` | `on_refresh(tokens)` |
| `on_after_request_verification` | `on_verification_requested(user, token)` |
| `on_after_verification` | `on_verified(user)` |
| `on_after_request_forgot_password` | `on_password_reset_requested(user, token)` |
| `on_after_reset_password` | `on_password_reset(user)` |
| `on_after_user_update` | none, use your own route |

### Settings

| v1 | v2 |
|----|----|
| `SECRET_KEY` | Now at least 32 characters |
| `ACCESS_TOKEN_EXPIRE_SECONDS` | The default is 15 minutes instead of 1 day |
| `REFRESH_TOKEN_EXPIRE_SECONDS` | The default is 1 day instead of 30 days |
| `ALLOW_UNVERIFIED_USERS=False` | `REQUIRE_VERIFIED_USER=True` |
| `ALLOW_INACTIVE_USERS` | Removed, inactive users can never log in |
| `USER_LOGIN_FIELDS` | `USER_LOGIN_FIELD`, one field |
| `DEFAULT_USER_IS_ACTIVE`, `DEFAULT_USER_IS_VERIFIED` | Defaults of your model |
| `DEFAULT_USER_ROLES` | An [`on_register` hook](accounts.md) |
| `ROUTER_AUTH_PREFIX` | `prefix` argument of the routers |
| `DEBUG`, `LOGIN_URL`, `*_AUDIENCE` | Removed |

### Routes

| v1 | v2 |
|----|----|
| `POST /auth/login` with a form | JSON `{"login", "password"}` |
| `POST /auth/refresh`, refresh token in the header | JSON `{"refresh_token"}`, unless you use cookies |
| `POST /auth/request-verification/{email}` | JSON `{"email"}` |
| `POST /auth/verify/{token}` | JSON `{"token"}`, returns 204 |
| `POST /auth/forgot-password/{email}` | JSON `{"email"}` |
| `POST /auth/signup` returns 200 | returns 201 |
| `/auth/authorize`, `/auth/callback` | `/auth/oauth/{provider}/redirect`, `/auth/oauth/{provider}/callback`. Change the callback URL at the provider, too |

Error responses have `status_code`, `title` and `message` instead of `code`, `title`, `message` and `debug`.

## Models

These models use your v1 tables without changes. This test in the repository runs them against a v1 database: `tests/test_migration_from_v1.py`.

```python
from fastauth.contrib.sqlalchemy.models import (
    BaseIdentityMixin,
    BaseSessionMixin,
    BaseUUIDUserMixin,
    RelatedUUIDUserMixin,
)
from fastauth.contrib.sqlalchemy.types import GUID


class RolePermission(Base):
    __tablename__ = "role_permission_rel"
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), primary_key=True)
    permission_id: Mapped[int] = mapped_column(ForeignKey("permissions.id"), primary_key=True)


class UserRole(Base):
    __tablename__ = "user_role_rel"
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), primary_key=True)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), primary_key=True)


class Permission(Base):
    __tablename__ = "permissions"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None]
    description: Mapped[str | None]
    resource: Mapped[str]
    action: Mapped[str]

    @property
    def code(self) -> str:  # the string you pass to require_permission
        return f"{self.resource}:{self.action}"


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True, index=True)
    permissions: Mapped[list[Permission]] = relationship(secondary=RolePermission.__table__)


class User(BaseUUIDUserMixin, Base):
    # GUID finds v1 rows on SQLite and MySQL. On PostgreSQL it is the native type
    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(unique=True, index=True)
    hashed_password: Mapped[str]
    is_active: Mapped[bool] = mapped_column(default=True)
    is_verified: Mapped[bool] = mapped_column(default=False)
    roles: Mapped[list[Role]] = relationship(secondary=UserRole.__table__)


# New tables
class Identity(RelatedUUIDUserMixin, BaseIdentityMixin[uuid.UUID], Base):
    pass


class Session(RelatedUUIDUserMixin, BaseSessionMixin[uuid.UUID], Base):
    pass
```

## Database migration

1. Back up the database.
2. Create a revision with `alembic revision --autogenerate`. It must only create `auth_identities` and `auth_sessions`. Remove everything else, especially a `drop_table("oauth_accounts")`.
3. If you use OAuth, copy the accounts at the end of `upgrade()`:

=== "PostgreSQL"
    ```python
    op.execute("""
        INSERT INTO auth_identities
            (id, user_id, provider, provider_user_id, meta_data, created_at)
        SELECT id, user_id, oauth_name, account_id, '{}', CURRENT_TIMESTAMP
        FROM oauth_accounts
    """)
    ```

=== "SQLite, MySQL"
    ```python
    op.execute("""
        INSERT INTO auth_identities
            (id, user_id, provider, provider_user_id, meta_data, created_at)
        SELECT REPLACE(id, '-', ''), user_id, oauth_name, account_id, '{}', CURRENT_TIMESTAMP
        FROM oauth_accounts
    """)
    ```

v1 did not prevent duplicate accounts. If the copy fails on `uq_identity`, find rows with the same `oauth_name` and `account_id` and decide which user keeps the account.

Drop `oauth_accounts` in a later release, when you are sure you will not go back.
