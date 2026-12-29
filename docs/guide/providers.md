# Providers

A provider checks credentials and says who the user is. The password provider is always there, add others with `AuthService(..., providers=[...])`.

## Password

Uses Argon2. Bcrypt hashes also work and are replaced with Argon2 on the next login. The error is the same for an unknown user and a wrong password.

For other login fields set `USER_LOGIN_FIELD`. For other hash algorithms pass a `pwdlib` configuration: `AuthService(..., hasher=PasswordHasher(PasswordHash(...)))`. Create the hasher once, not on every request.

## Magic link

A token works once, so it needs a strategy that can revoke tokens, [Redis or database](strategies.md).

```python
from fastauth.providers.magic_link import MagicLinkProvider

magic_link = MagicLinkProvider(RedisStrategy(redis))

class MagicLinkRequest(BaseModel):
    token: str

app.include_router(
    get_auth_router(security, MagicLinkRequest, provider="magic_link", prefix="/auth/magic")
)
```

Create a token with `await magic_link.create_token(user.id)` and send it to the user.

## OAuth

See [OAuth](oauth.md).

## Your own

```python
from fastauth.core.exceptions import AuthenticationError
from fastauth.core.identity import IdentityData

class APIKeyProvider:
    provider_name = "api_key"

    async def authenticate(self, credentials) -> IdentityData:
        user_id = await find_user_by_key(credentials.api_key)
        if user_id is None:
            raise AuthenticationError("Invalid API key")
        return IdentityData(self.provider_name, str(user_id), user_id=user_id)
```

Set `user_id` if you know the user. Leave it out for external accounts, then the user is found by `provider_user_id` in the identities table.
