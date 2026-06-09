# Token Strategies

A **token strategy** is responsible for creating, verifying, revoking, and checking tokens. FastAuth ships with three strategies. All of them satisfy the `TokenStrategy` protocol.

```python
class TokenStrategy(Protocol[PK]):
    async def create(self, payload: TokenPayload[PK]) -> str: ...
    async def verify(self, token: str) -> TokenPayload[PK]: ...
    async def revoke(self, token: str) -> None: ...
    async def is_revoked(self, token: str) -> bool: ...
```

---

## JWTStrategy

Stateless tokens signed with HMAC or RSA. No database calls needed for verification — expiry and validity are encoded in the token itself. `revoke()` is a no-op (use short `ACCESS_LIFETIME` or pair with server-side sessions for revocability).

```python
from fastauth.strategies.jwt import JWTStrategy
from fastauth.conf import JWTSettings

strategy = JWTStrategy(
    settings=JWTSettings(JWT_SECRET_KEY="secret"),
    sub_coerce_callback=uuid.UUID,   # converts sub string → UUID on verify
    extra_claims={"iss": "myapp"},   # always included in every token
    validators={"iss": "myapp"},     # checked on every verify()
)
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `settings` | `JWTSettings` | JWT configuration (secret, algorithm, lifetimes). |
| `sub_coerce_callback` | `Callable[[str], PK] \| None` | Converts the `sub` string back to your PK type (e.g. `uuid.UUID`, `int`). |
| `extra_claims` | `dict` | Claims always added to every token on creation. |
| `validators` | `dict` | Claims that must be present and match on verification. |

### How expired tokens are handled

When a JWT is expired, `verify()` raises `TokenExpired`. The exception carries the decoded payload so that logout can still extract the `session_id` and revoke the session:

```python
try:
    payload = await strategy.verify(token)
except TokenExpired as e:
    session_id = e.payload.session_id   # still accessible
```

`AuthService` handles this transparently in the logout flow.

---

## RedisStrategy

Opaque random tokens stored in Redis. Fully revocable — deleting the key invalidates the token instantly. Requires the `redis` extra.

```python
from fastauth.strategies.redis import RedisStrategy
from fastauth.conf import RedisSettings
import redis.asyncio as aioredis

client = aioredis.from_url("redis://localhost:6379")

strategy = RedisStrategy(
    settings=RedisSettings(TOKEN_MAX_AGE=54000, KEY_PREFIX="token:"),
    client=client,
    sub_coerce_callback=uuid.UUID,
)
```

Token data is serialised as JSON in Redis. The TTL is computed from `payload.exp`; if `exp` is not set, `TOKEN_MAX_AGE` is used as the fallback.

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `settings` | `RedisSettings` | Redis-specific config. |
| `client` | `aioredis.Redis` | Async Redis client. |
| `sub_coerce_callback` | `Callable \| None` | Same as JWTStrategy. |

---

## SAStrategy (Database-backed)

Stores token hashes in a SQL table via a `SATokenRepository`. Like Redis, fully revocable. Requires the `sqlalchemy` extra.

```python
from fastauth.contrib.sqlalchemy.strategy import SAStrategy
from fastauth.contrib.sqlalchemy.repositories import SATokenRepository
from .models import Token   # your model with BaseTokenMixin

class TokenRepository(SATokenRepository):
    model = Token

# Inside your dependency factory:
token_repo = TokenRepository(session)
strategy = SAStrategy(repo=token_repo)
```

Only the SHA-256 hash of the token is stored; the raw token value is returned to the client and never persisted.

---

## Using Strategies with TokenService

Strategies are wrapped in `TokenConfig` and passed to `TokenService`:

```python
from fastauth.services.token import TokenService, TokenConfig

token_svc = TokenService(
    access=TokenConfig(strategy=access_strategy, lifetime=900),
    refresh=TokenConfig(strategy=refresh_strategy, lifetime=86400),  # optional
)
```

You can mix strategies — for example, JWT for access tokens (fast, no DB) and Redis for refresh tokens (revocable):

```python
token_svc = TokenService(
    access=TokenConfig(strategy=JWTStrategy(settings.jwt), lifetime=900),
    refresh=TokenConfig(strategy=RedisStrategy(redis_settings, client), lifetime=86400),
)
```

---

## Writing a Custom Strategy

Implement the four methods and you're done — FastAuth uses structural typing (Protocol), so no inheritance is needed:

```python
class MyStrategy:
    async def create(self, payload: TokenPayload) -> str:
        ...

    async def verify(self, token: str) -> TokenPayload:
        ...

    async def revoke(self, token: str) -> None:
        ...

    async def is_revoked(self, token: str) -> bool:
        ...
```