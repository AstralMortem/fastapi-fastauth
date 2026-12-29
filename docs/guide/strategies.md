# Token Strategies

| Strategy | Storage | Can revoke one token |
|----------|---------|----------------------|
| `JWTStrategy` (default) | none | no, use [sessions](sessions.md) |
| `RedisStrategy` | Redis, only a hash of the token | yes |
| `SAStrategy` | SQL table, only a hash of the token | yes |

`access_strategy` is used for access and all short-lived tokens, `refresh_strategy` is the same by default.

```python
from fastauth.strategies.redis import RedisStrategy

AuthService(settings, UserRepository(db), refresh_strategy=RedisStrategy(redis))
```

## JWT claims

```python
JWTStrategy(settings, extra_claims={"iss": "my-app"}, validators={"iss": "my-app"})
```

`extra_claims` are added to every token, `validators` must match in every token.

## Database

```python
from fastauth.contrib.sqlalchemy.models import BaseTokenMixin, RelatedUUIDUserMixin
from fastauth.contrib.sqlalchemy.repositories import SATokenRepository
from fastauth.contrib.sqlalchemy.strategy import SAStrategy

class Token(RelatedUUIDUserMixin, BaseTokenMixin[uuid.UUID], Base):
    pass

class TokenRepository(SATokenRepository):
    model = Token

AuthService(settings, UserRepository(db), access_strategy=SAStrategy(TokenRepository(db)))
```

Expired rows are not deleted, do that from time to time by `expires_at`.

## Your own

```python
class MyStrategy:
    revocable = True

    async def create(self, payload: TokenPayload) -> str: ...
    async def verify(self, token: str) -> TokenPayload: ...  # raise InvalidToken
    async def revoke(self, token: str) -> None: ...
```

Store every field of `TokenPayload`, especially `type`.
