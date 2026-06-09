# Configuration

All configuration is done via `FastAuthSettings` and its nested settings classes. They are built on **Pydantic Settings**, so every field can be set from environment variables.

## FastAuthSettings

```python
from fastauth import FastAuthSettings
from fastauth.conf import JWTSettings, CookieSettings

settings = FastAuthSettings(
    jwt=JWTSettings(JWT_SECRET_KEY="secret"),
    cookie=CookieSettings(),
    AUTOREGISTER_USER=False,
    USER_LOGIN_FIELD="email",
    USER_PASSWORD_FIELD="hashed_password",
    STATE_TOKEN_LIFETIME=600,
)
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `jwt` | `JWTSettings \| None` | `None` | JWT configuration. Required when using `JWTStrategy`. |
| `cookie` | `CookieSettings \| None` | `None` | Cookie transport configuration. |
| `oauth` | `dict[str, OAuthProviderSettings]` | `{}` | OAuth provider configs keyed by provider name. |
| `AUTOREGISTER_USER` | `bool` | `False` | Automatically create a user on first OAuth login. |
| `USER_LOGIN_FIELD` | `str` | `"email"` | Model field used as the login identifier for `PasswordProvider`. |
| `USER_PASSWORD_FIELD` | `str` | `"hashed_password"` | Model field holding the hashed password. |
| `STATE_TOKEN_LIFETIME` | `int` | `600` | OAuth state token TTL in seconds. |

---

## JWTSettings

```python
from fastauth.conf import JWTSettings

jwt = JWTSettings(
    JWT_SECRET_KEY="super-secret-key",   # required
    JWT_ALGORITHM="HS256",
    ACCESS_LIFETIME=900,                 # 15 minutes
    REFRESH_LIFETIME=86400,              # 24 hours
)
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `JWT_SECRET_KEY` | `SecretStr` | — | **Required.** Secret used to sign tokens. |
| `JWT_ALGORITHM` | `str` | `"HS256"` | JWT signing algorithm (e.g. `"RS256"` for asymmetric). |
| `ACCESS_LIFETIME` | `int` | `900` | Access token TTL in seconds. |
| `REFRESH_LIFETIME` | `int` | `86400` | Refresh token TTL in seconds. |

!!! warning "Keep your secret safe"
    Never commit `JWT_SECRET_KEY` to source control. Use environment variables or a secrets manager in production.

---

## CookieSettings

```python
from fastauth.conf import CookieSettings

cookie = CookieSettings(
    NAME="access_token",
    MAX_AGE=0,          # session cookie
    SECURE=True,
    HTTPONLY=True,
    SAMESITE="lax",
)
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `NAME` | `str` | `"access_token"` | Cookie name. |
| `MAX_AGE` | `int` | `0` | Cookie lifetime in seconds. `0` = session cookie. |
| `SECURE` | `bool` | `True` | Require HTTPS. |
| `HTTPONLY` | `bool` | `True` | Block JavaScript access. |
| `SAMESITE` | `"lax" \| "strict" \| "none"` | `"lax"` | SameSite policy. |

---

## OAuthProviderSettings

One instance per provider, stored in `FastAuthSettings.oauth`:

```python
from fastauth.conf import OAuthProviderSettings, FastAuthSettings

settings = FastAuthSettings(
    oauth={
        "google": OAuthProviderSettings(
            CLIENT_ID="your-client-id",
            CLIENT_SECRET="your-client-secret",
            REDIRECT_URI="https://yourapp.com/auth/oauth/google/callback",
            INCLUDE_FIELDS=["picture", "name"],
        )
    }
)
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `CLIENT_ID` | `str` | — | OAuth app client ID. |
| `CLIENT_SECRET` | `SecretStr` | — | OAuth app client secret. |
| `REDIRECT_URI` | `str` | — | Callback URL registered with the provider. |
| `INCLUDE_FIELDS` | `list[str]` | `[]` | Extra profile fields to fetch and store in identity metadata. |

---

## RedisSettings

Used by `RedisStrategy`:

```python
from fastauth.conf import RedisSettings

redis = RedisSettings(
    TOKEN_MAX_AGE=54000,   # 15 hours
    KEY_PREFIX="token:",
)
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `TOKEN_MAX_AGE` | `int` | `54000` | Fallback TTL when token has no `exp` claim. |
| `KEY_PREFIX` | `str` | `"token:"` | Redis key prefix. |

---

## Environment Variables

Because settings use Pydantic Settings, you can configure everything via environment variables:

```bash
JWT_SECRET_KEY=mysecret
JWT_ALGORITHM=HS256
ACCESS_LIFETIME=900
```

Or use a `.env` file and pass `_env_file=".env"` to the settings constructor.