# Lifecycle Hooks

Hooks let you run your own async functions when key authentication events occur — without modifying FastAuth internals.

---

## Available Hooks

| Hook | Event | Signature |
|------|-------|-----------|
| `on_login` | After successful login | `(tokens, user, identity, session) → None` |
| `on_logout` | After logout | `(token_payload) → None` |
| `on_refresh` | After token refresh | `(tokens) → None` |
| `on_register` | After a new user is created via autoregister | `(user, identity) → None` |

---

## Registering Hooks

Hooks are registered on the `HookRegistry` that is attached to your `FastAuth` instance.

```python
from fastauth import FastAuth

security = FastAuth(...)

@security.hooks.on_login
async def send_login_notification(tokens, user, identity, session):
    await email_service.send(
        user.email,
        subject="New login detected",
        body=f"Provider: {identity.provider}",
    )

@security.hooks.on_logout
async def log_logout(payload):
    logger.info("User %s logged out (session: %s)", payload.sub, payload.session_id)

@security.hooks.on_refresh
async def track_refresh(tokens):
    metrics.increment("token.refreshed")

@security.hooks.on_register
async def welcome_new_user(user, identity):
    await email_service.send(user.email, subject="Welcome!")
```

---

## Hook Signatures in Detail

### `on_login`

```python
type LoginHook[UserT, SessionT] = Callable[
    [IssuedTokens, UserT, IdentityT, SessionT | None],
    Awaitable[None]
]
```

- `tokens` — the issued access and refresh tokens.
- `user` — your user model instance.
- `identity` — the identity record (provider + provider_user_id).
- `session` — the opened session, or `None` if sessions are disabled.

### `on_logout`

```python
type LogoutHook = Callable[[TokenPayload], Awaitable[None]]
```

- `payload` — the payload from the revoked access token.

### `on_refresh`

```python
type RefreshHook = Callable[[IssuedTokens], Awaitable[None]]
```

- `tokens` — the newly issued tokens.

### `on_register`

```python
type RegisterHook[UserT] = Callable[[UserT, IdentityT], Awaitable[None]]
```

- `user` — the newly created user.
- `identity` — the associated identity.

---

## Custom HookRegistry

If you need multiple hooks per event, or want to define hooks as methods on a class, subclass `HookRegistry`:

```python
from fastauth.integration.hooks import HookRegistry
from fastauth.core.token import IssuedTokens

class AppHooks(HookRegistry):
    async def after_login(self, tokens: IssuedTokens, user, identity, session):
        await self._audit(user.id, "login")
        await self._update_last_seen(user.id)

    async def after_logout(self, payload):
        await self._audit(payload.sub, "logout")

    async def _audit(self, user_id, action: str):
        ...

    async def _update_last_seen(self, user_id):
        ...

security = FastAuth(
    ...,
    hooks=AppHooks,   # pass the class, not an instance
)
```

!!! note
    The `hooks` parameter to `FastAuth` accepts a **class** (not an instance). FastAuth instantiates it once and reuses it.