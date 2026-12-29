# Hooks

Run your own async functions on auth events.

```python
@security.hooks.on_login
async def remember_login(tokens, user, identity, session):
    ...
```

| Hook | Arguments |
|------|-----------|
| `before_login` | provider name, credentials |
| `on_login_failed` | provider name, credentials, error |
| `on_login` | tokens, user, identity or `None`, session or `None` |
| `on_refresh` | tokens |
| `on_logout` | token payload |
| `on_register` | user, identity or `None` |
| `on_verification_requested` | user, token |
| `on_verified` | user |
| `on_password_reset_requested` | user, token |
| `on_password_reset` | user |
| `on_security_context` | security context, on every authenticated request |

Hooks run before the request's database session is committed. An error in a hook fails the request.

## Limit login attempts

FastAuth does not limit password attempts by itself. Use the hooks with a shared store such as Redis:

```python
from fastauth.core.exceptions import TooManyRequests

@security.hooks.before_login
async def limit_attempts(provider, credentials):
    login = getattr(credentials, "login", None)
    if login and int(await redis.get(f"failed:{login}") or 0) >= 10:
        raise TooManyRequests()

@security.hooks.on_login_failed
async def count_failure(provider, credentials, error):
    login = getattr(credentials, "login", None)
    if login:
        await redis.incr(f"failed:{login}")
        await redis.expire(f"failed:{login}", 900)
```

Two-factor codes come through the same hooks with the provider `totp` and the user id as `login`. Do not count in the request's database session, it is rolled back when the login fails.

To limit by IP address, use a normal FastAPI dependency: `app.include_router(get_auth_router(security), dependencies=[...])`.
