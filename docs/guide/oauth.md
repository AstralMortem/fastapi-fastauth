# OAuth

Install the `oauth` extra and add a table for external accounts:

```python
from fastauth.contrib.sqlalchemy.models import BaseIdentityMixin, RelatedUUIDUserMixin
from fastauth.contrib.sqlalchemy.repositories import SAIdentityRepository

class Identity(RelatedUUIDUserMixin, BaseIdentityMixin[uuid.UUID], Base):
    pass

class IdentityRepository(SAIdentityRepository):
    model = Identity
```

Wrap any [httpx-oauth client](https://frankie567.github.io/httpx-oauth/) in `OAuthProvider`:

```python
from httpx_oauth.clients.google import GoogleOAuth2
from fastauth.providers.oauth import OAuthProvider
from fastauth.routes.oauth import get_oauth_router

google = OAuthProvider(GoogleOAuth2("client-id", "client-secret"))

async def get_auth_service(db: SessionDep):
    return AuthService(
        settings,
        UserRepository(db),
        identities=IdentityRepository(db),
        providers=[google],
    )

app.include_router(get_oauth_router(security))
```

## Flow

1. The frontend calls `GET /auth/oauth/google/redirect` and sends the browser to the returned `url`.
2. The provider redirects to `GET /auth/oauth/google/callback`, which returns tokens like a normal login.

The first request sets a cookie that proves in the callback that the same browser started the login. A frontend on another origin has to send it with `credentials: "include"`, and CORS has to allow that.

If your frontend handles the callback, set `OAuthProvider(client, redirect_uri="https://app.example.com/callback")` and pass `code` and `state` on to the callback route.

## New users

With `AUTOREGISTER_USER=True` an unknown account creates a user with its email and a random password. For more fields pass your own function:

```python
async def create_user(data: IdentityData) -> User:
    ...

app.include_router(get_oauth_router(security, create_user=create_user))
```

If a user with this email already exists, the login fails unless `OAUTH_ASSOCIATE_BY_EMAIL` is on. Read the [warning](configuration.md) first.

## Linked accounts

`service.identities` has `list_for_user`, `attach` and `detach`. The provider's `access_token` and `refresh_token` are stored unencrypted in `meta_data` of the identity.
