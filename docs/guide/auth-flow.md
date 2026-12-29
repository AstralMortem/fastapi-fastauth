# How it works

```
FastAuth            dependencies and responses for your routes
 └─ AuthService     login, refresh, logout, access checks
     ├─ providers      who is the user: password, OAuth, magic link
     ├─ strategies     how tokens are stored: JWT, Redis, database
     └─ repositories   users (required), sessions, identities, roles, permissions
AccountService      signup, verification, password reset
TwoFactorService    codes from an authenticator app
transports          where tokens travel: header, cookie, body
```

**Login**: the provider checks the credentials, `AuthService` checks that the user is active, opens a session, issues an access and a refresh token, and the transport delivers them.

**Request**: the transport reads the access token, the strategy verifies it, the session is checked, roles and permissions are loaded.

## In your routes

```python
@app.get("/me")
async def me(user: User = security.current_user()):
    ...

@app.get("/context")
async def context(ctx: SecurityContext = security.authenticated()):
    ctx.principal.id, ctx.session_id, ctx.roles, ctx.permissions
```

| Dependency | Returns |
|------------|---------|
| `security.current_user()` | The user from the database. Rejects inactive users. |
| `security.authenticated()` | `SecurityContext`, without loading the user. |
| `security.require_role(...)` | `SecurityContext`, see [Authorization](authorization.md). |
| `security.require_permission(...)` | `SecurityContext` |
| `security.Service`, `security.Account`, `security.TwoFactor` | The services. |

These are ready to use as default values, do not wrap them in `Depends`.

!!! note "Deactivated users"
    `authenticated()` and the `require_*` dependencies accept an access token until it expires. To lock a user out at once, also call `service.revoke_all_sessions(user.id)`.

## Token types

Every token has a type: `access`, `refresh`, `verification`, `password_reset` and so on. A token of one type is never accepted in place of another.
