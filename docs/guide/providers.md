# Auth Providers

A **provider** authenticates credentials and returns an `IdentityData` object that identifies the user on that specific platform (password, Google, GitHub, etc.).

```python
class AuthProvider(Protocol):
    provider_name: str
    async def authenticate(self, credentials: Any) -> IdentityData: ...
```

The `IdentityData` is then used by `IdentityService` to look up (or create) the associated user.

---

## PasswordProvider

Classic email/username + password login. Uses Argon2 hashing by default.

```python
from fastauth.providers.password import PasswordProvider
from fastauth.utils.passwords import Argon2Hasher

provider = PasswordProvider(
    user_repo=user_repo,
    hasher=Argon2Hasher(),          # default; can swap for bcrypt etc.
    login_field="email",            # field on your User model
    password_field="hashed_password",
)
```

### Credentials schema

Your login body must have `login` and `password` fields (matching the `PasswordCredentials` protocol):

```python
from pydantic import BaseModel

class LoginBody(BaseModel):
    login: str       # maps to USER_LOGIN_FIELD
    password: str
```

### Timing-safe authentication

`PasswordProvider` always runs the hasher — even when the user is not found — to prevent timing-based user enumeration attacks.

### Password rehashing

If the stored hash needs rehashing (e.g. after upgrading Argon2 parameters), the provider automatically updates it on successful login.

### Custom hasher

Implement the `BasePasswordHasher` protocol:

```python
class BasePassworHasher(Protocol):
    def hash(self, password: str) -> str: ...
    def verify(self, plain: str, hash: str) -> bool: ...
    def check(self, plain: str, hash: str) -> tuple[bool, str | None]: ...
    def dummy(self) -> str: ...   # pre-computed hash for timing safety
```

---

## MagicLinkProvider

Authenticates via a one-time token (e.g., sent by email). The token is verified then immediately revoked.

```python
from fastauth.providers.magic_link import MagicLinkProvider

provider = MagicLinkProvider(token_strategy=redis_strategy)
```

The provider verifies the token using the supplied strategy and revokes it after a single use. Credentials must have a `token` field:

```python
class MagicLinkBody(BaseModel):
    token: str
```

### Typical flow

1. User requests a magic link → your code issues a short-lived token and emails it.
2. User clicks the link → your endpoint calls `service.login(body, provider_name="magic_link")`.
3. The token is consumed and the user is logged in.

---

## OAuth Providers

See the dedicated [OAuth guide](oauth.md) for full setup instructions. The short version:

```python
from httpx_oauth.clients.google import GoogleOAuth2
from fastauth.providers.oauth import create_oauth_provider

google_provider = create_oauth_provider(GoogleOAuth2, settings)
```

---

## Writing a Custom Provider

Any object with `provider_name` and an async `authenticate` method works:

```python
from fastauth.core.identity import IdentityData

class APIKeyProvider:
    provider_name = "api_key"

    def __init__(self, key_store):
        self._keys = key_store

    async def authenticate(self, credentials) -> IdentityData:
        user_id = await self._keys.lookup(credentials.api_key)
        if user_id is None:
            raise AuthenticationError("Invalid API key")
        return IdentityData(
            provider=self.provider_name,
            provider_user_id=str(user_id),
            meta_data={},
        )
```

Register it alongside other providers in `AuthService`:

```python
AuthService(
    ...,
    providers=[password_provider, api_key_provider],
)
```

Then call `service.login(creds, provider_name="api_key")`.