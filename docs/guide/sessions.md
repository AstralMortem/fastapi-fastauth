# Sessions

Without sessions a JWT token works until it expires, even after logout. Sessions add a row in the database for every login and check it on every request. **Turn them on unless you have a reason not to.**

```python
from fastauth.contrib.sqlalchemy.models import BaseSessionMixin, RelatedUUIDUserMixin
from fastauth.contrib.sqlalchemy.repositories import SASessionRepository

class Session(RelatedUUIDUserMixin, BaseSessionMixin[uuid.UUID], Base):
    pass

class SessionRepository(SASessionRepository):
    model = Session

async def get_auth_service(db: SessionDep):
    return AuthService(settings, UserRepository(db), sessions=SessionRepository(db))
```

After you turn them on, users have to log in again.

## Manage devices

```python
from fastauth.routes import get_sessions_router

app.include_router(get_sessions_router(security))
```

| Route | |
|-------|-|
| `GET /auth/sessions` | List active sessions |
| `DELETE /auth/sessions/{id}` | Close one session |
| `DELETE /auth/sessions` | Log out everywhere |

In your own code use `service.list_sessions`, `revoke_session` and `revoke_all_sessions`.

## Stolen refresh tokens

Every refresh token works once. If one is used again, somebody has a copy, so the whole session is closed and the user has to log in.

This means a client must not refresh twice at the same time with the same token, for example from two browser tabs. Let one tab do it and share the result.

If you call `service.refresh()` yourself, catch `RefreshTokenReused` and return a response. If it reaches your database dependency as an exception, closing the session is rolled back.
