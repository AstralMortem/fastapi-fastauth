# Authentication Flow

Understanding how the pieces fit together makes it much easier to configure FastAuth for your use case.

## Architecture Overview

```
Request
  │
  ▼
Transport          ← extracts the raw token string from the request
  │                  (Bearer header, Cookie, Query param, Body)
  ▼
TokenStrategy      ← verifies the token and returns a TokenPayload
  │                  (JWT, Redis, or database-backed)
  ▼
SessionService     ← (optional) validates the server-side session
  │
  ▼
AuthorizationSvc   ← (optional) loads roles & permissions from DB
  │
  ▼
SecurityContext    ← passed to your route handler
```

## Login Flow

```
POST /auth/login  {credentials}
  │
  ▼
AuthProvider.authenticate(credentials) → IdentityData
  │  (PasswordProvider, OAuthProvider, MagicLinkProvider)
  ▼
IdentityService.resolve_user(identity_data)
  │  Looks up identity → user. Creates both if autoregister=True.
  ▼
SessionService.open(user_id)     ← optional, creates server-side session
  │
  ▼
TokenService.issue(user_id, session_id)
  │  Calls strategy.create() for access (and optionally refresh) token
  ▼
hooks.emit("after_login", tokens, user, identity, session)
  │
  ▼
Transport.attach(response, token)   ← writes token to response
```

## Request Authentication Flow

```
GET /protected
  │
  ▼
Transport.extract(request) → raw_token
  │
  ▼
TokenStrategy.verify(raw_token) → TokenPayload
  │
  ▼
TokenStrategy.is_revoked(raw_token) → bool   ← skippable for JWT
  │
  ▼
SessionService.validate(session_id)          ← optional
  │
  ▼
AuthorizationService.build_security_context() → SecurityContext
  │  loads roles + permissions from DB, merges with token scopes
  ▼
Your route handler receives SecurityContext
```

## Key Data Structures

### TokenPayload

Produced by `TokenStrategy.verify()`:

```python
@dataclass
class TokenPayload[PK]:
    sub: PK             # user ID
    jti: UUID           # unique token ID
    iat: datetime       # issued at
    exp: datetime       # expires at
    session_id: UUID    # links to server-side session (optional)
    scopes: list[str]   # token-level permissions
    claims: dict        # arbitrary extra data
```

### SecurityContext

What your route handlers receive from `security.authenticated()`:

```python
@dataclass
class SecurityContext[PK]:
    principal: Principal   # .id = user ID
    session_id: UUID       # server-side session (optional)
    permissions: frozenset[str]
    roles: frozenset[str]
```

### IssuedTokens

Returned by `AuthService.login()` and `AuthService.refresh()`:

```python
@dataclass
class IssuedTokens:
    access_token: str
    access_payload: TokenPayload
    refresh_token: str | None
    refresh_payload: TokenPayload | None
```

## Composing Services

`AuthService` is assembled from smaller services. You only wire up what you need:

```python
AuthService(
    token_svc=...,       # required
    identity_svc=...,    # required
    session_svc=...,     # optional — enables server-side sessions
    authz_svc=...,       # optional — enables RBAC
    providers=[...],     # one or more AuthProvider instances
    hooks=...,           # optional lifecycle hooks
)
```