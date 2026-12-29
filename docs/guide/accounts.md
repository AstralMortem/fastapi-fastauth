# Accounts

```python
from fastauth.routes import (
    get_reset_password_router,
    get_signup_router,
    get_users_router,
    get_verification_router,
)
from fastauth.schemas import BaseUserCreate, BaseUserRead, BaseUserUpdate

class UserRead(BaseUserRead[uuid.UUID]):
    name: str

class UserCreate(BaseUserCreate):
    name: str

class UserUpdate(BaseUserUpdate):
    name: str | None = None

app.include_router(get_signup_router(security, UserCreate, UserRead))
app.include_router(get_users_router(security, UserRead, UserUpdate))
app.include_router(get_verification_router(security))
app.include_router(get_reset_password_router(security))
```

| Route | Body |
|-------|------|
| `POST /auth/signup` | `UserCreate` |
| `GET /users/me`, `PATCH /users/me` | `UserUpdate` |
| `POST /auth/request-verification` | `{"email"}` |
| `POST /auth/verify` | `{"token"}` |
| `POST /auth/forgot-password` | `{"email"}` |
| `POST /auth/reset-password` | `{"token", "new_password"}` |

Users can never set `is_active`, `is_verified`, `is_superuser`, `roles` or the password hash, even if your schema has these fields.

## Send the emails

FastAuth creates the tokens, you send them. Do the sending in the background: otherwise the slower response reveals that the email is registered.

```python
@security.hooks.on_verification_requested
async def send_verification(user, token):
    queue.send_email(user.email, f"https://example.com/verify?token={token}")

@security.hooks.on_password_reset_requested
async def send_password_reset(user, token):
    queue.send_email(user.email, f"https://example.com/reset?token={token}")
```

Verification needs an `is_verified` field on the user model. Changing the email resets it.

A password reset token works once and closes all [sessions](sessions.md) of the user. Without sessions, refresh tokens issued before stay valid until they expire.

## Default roles

```python
@security.hooks.on_register
async def add_default_role(user, identity):
    ...
```
