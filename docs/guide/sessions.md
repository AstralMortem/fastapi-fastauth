# Sessions

Server-side sessions let you **invalidate all tokens** issued in a session — regardless of whether the tokens themselves have expired. This is the primary mechanism for "log out everywhere" or forced session revocation.

Sessions are optional. If you don't pass a `session_svc` to `AuthService`, tokens carry no `session_id` and no session validation occurs.

---

## How Sessions Work

1. On login, `SessionService.open()` creates a session row and returns its UUID.
2. The `session_id` is embedded in the issued `TokenPayload`.
3. On each authenticated request, `SessionService.validate(session_id)` checks that the session still exists and `is_active=True`.
4. On logout, `SessionService.revoke(session_id)` flips `is_active=False`, immediately invalidating all tokens in that session.

---

## Setup

### 1. Add the session model

```python
# models.py
import uuid
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import ForeignKey
from fastauth.contrib.sqlalchemy.models import BaseSessionMixin

class Session(BaseSessionMixin[uuid.UUID], Base):
    # link to your user table
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
```

### 2. Create the repository

```python
from fastauth.contrib.sqlalchemy.repositories import SASessionRepository
from .models import Session
import uuid

class SessionRepository(SASessionRepository[Session, uuid.UUID]):
    model = Session
```

### 3. Wire up SessionService

```python
from fastauth.services.session import SessionService

session_svc = SessionService(
    repo=SessionRepository(db_session),
    default_lifetime=86400,   # 24 hours in seconds
)
```

### 4. Pass it to AuthService

```python
AuthService(
    token_svc=token_svc,
    identity_svc=identity_svc,
    session_svc=session_svc,   # ← add this
    providers=[...],
)
```

---

## SessionService API

### `open(user_id, lifetime=None) → SessionT`

Creates a new session for the user. `lifetime` overrides `default_lifetime`.

### `validate(session_id) → SessionT`

Checks the session is active. Raises `SessionRevoked` if not found or inactive.

### `revoke(session_id) → None`

Deactivates a single session.

### `revoke_all(user_id) → None`

Deactivates all active sessions for a user — useful for "log out everywhere":

```python
@app.post("/logout-all")
async def logout_all(
    ctx = security.authenticated(),
    svc: AuthService = security.Service,
):
    await svc._session_svc.revoke_all(ctx.principal.id)
    return {"detail": "All sessions revoked"}
```

### `list_for_user(user_id) → list[SessionT]`

Returns all active sessions for a user — useful for a "manage devices" UI.

---

## Session Expiry

Sessions have an `expires_at` field set at creation time. However, **FastAuth does not automatically reject expired sessions** — it only checks `is_active`. If you want hard expiry enforcement, add a check in your `validate` override or use a background task to prune expired sessions.