# Configuration

`FastAuthSettings` is a Pydantic settings class. Pass values to it, set environment variables with the same names, or inherit from it in your own settings.

```python
from fastauth import FastAuthSettings

settings = FastAuthSettings()  # SECRET_KEY comes from the environment
```

| Setting | Default | Description |
|---------|---------|-------------|
| `SECRET_KEY` | required | At least 32 characters. Signs JWT tokens and the OAuth state. Create one with `openssl rand -hex 32`. |
| `JWT_ALGORITHM` | `HS256` | `HS256`, `HS384` or `HS512`. |
| `ACCESS_TOKEN_EXPIRE_SECONDS` | 15 minutes | |
| `REFRESH_TOKEN_EXPIRE_SECONDS` | 1 day | |
| `USE_REFRESH_TOKEN` | `True` | |
| `SESSION_EXPIRE_SECONDS` | 30 days | Refreshing does not prolong a session. |
| `USER_LOGIN_FIELD` | `email` | Model field users log in with. |
| `USER_PASSWORD_FIELD` | `hashed_password` | |
| `REQUIRE_VERIFIED_USER` | `False` | Block users with `is_verified=False`. |
| `VERIFICATION_TOKEN_EXPIRE_SECONDS` | 1 day | |
| `RESET_TOKEN_EXPIRE_SECONDS` | 1 hour | |
| `AUTOREGISTER_USER` | `False` | Create a user on the first OAuth login. |
| `OAUTH_ASSOCIATE_BY_EMAIL` | `False` | Link an OAuth account to an existing user with the same email. |
| `STATE_TOKEN_EXPIRE_SECONDS` | 10 minutes | Time to finish an OAuth login. |
| `TOTP_ISSUER` | `FastAuth` | Name in the authenticator app. |
| `COOKIE_ACCESS_TOKEN_NAME` | `access_token` | |
| `COOKIE_REFRESH_TOKEN_NAME` | `refresh_token` | |
| `COOKIE_PATH` | `/` | |
| `COOKIE_DOMAIN` | `None` | |
| `COOKIE_SECURE` | `True` | Set `False` to use cookies over plain HTTP. |
| `COOKIE_HTTPONLY` | `True` | |
| `COOKIE_SAMESITE` | `lax` | `lax`, `strict` or `none`. With `none` you need your own CSRF protection. |

!!! warning
    Only turn on `OAUTH_ASSOCIATE_BY_EMAIL` if every OAuth provider you use verifies emails. Otherwise somebody can register your user's email there and take over the account.
