# Database

## SQLAlchemy

Models are mixins in `fastauth.contrib.sqlalchemy.models`, repositories are in `fastauth.contrib.sqlalchemy.repositories`. Each guide shows the ones it needs.

Repositories call `flush()` and never `commit()`. Commit in your session dependency and roll back on errors, like in the [quick start](quickstart.md).

### Integer ids

```python
from fastauth.contrib.sqlalchemy.models import BaseIntUserMixin, RelatedIntUserMixin

class User(BaseIntUserMixin, Base):
    ...

AuthService(settings, UserRepository(db), parse_id=int)
```

Use `RelatedIntUserMixin` instead of `RelatedUUIDUserMixin` in the other models.

## Other databases

Write classes with the methods from `fastauth.ports.repositories`. There is nothing to inherit. For password login only the user repository is needed:

```python
class UserRepository:
    async def get(self, user_id): ...
    async def get_by_field(self, field, value): ...
    async def create(self, payload: dict): ...
    async def update(self, user, payload: dict): ...
```
