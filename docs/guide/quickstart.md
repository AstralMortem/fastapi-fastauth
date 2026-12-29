# Quick Start

Password login with JWT tokens and a SQLAlchemy database. Besides the `sqlalchemy` extra it needs `aiosqlite` and `uvicorn`. Put everything in one `main.py`, or split it as you like.

## 1. Model and repository

```python
import uuid
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from fastauth import AuthService, FastAuth, FastAuthError, FastAuthSettings
from fastauth.contrib.sqlalchemy.models import BaseUUIDUserMixin
from fastauth.contrib.sqlalchemy.repositories import SAUserRepository
from fastauth.routes import get_auth_router, get_signup_router
from fastauth.schemas import BaseUserCreate, BaseUserRead
from fastauth.transports.bearer import BearerTransport


class Base(DeclarativeBase):
    pass


class User(BaseUUIDUserMixin, Base):
    email: Mapped[str] = mapped_column(unique=True, index=True)
    hashed_password: Mapped[str]
    is_active: Mapped[bool] = mapped_column(default=True)


class UserRepository(SAUserRepository):
    model = User
```

## 2. Database session

Repositories do not commit, so the dependency has to.

```python
engine = create_async_engine("sqlite+aiosqlite:///app.db")
session_factory = async_sessionmaker(engine, expire_on_commit=False)


async def get_db():
    async with session_factory() as db:
        try:
            yield db
            await db.commit()
        except Exception:
            await db.rollback()
            raise


SessionDep = Annotated[AsyncSession, Depends(get_db)]
```

## 3. FastAuth

```python
settings = FastAuthSettings(SECRET_KEY="change-me-to-a-long-random-secret-key")


async def get_auth_service(db: SessionDep):
    return AuthService(settings, UserRepository(db))


security = FastAuth(settings, get_auth_service, BearerTransport())
```

`get_auth_service` is a normal FastAPI dependency. Every other feature is one more argument of `AuthService`.

## 4. App

```python
@asynccontextmanager
async def lifespan(app):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(lifespan=lifespan)
FastAuthError.register(app)  # turns FastAuth errors into JSON responses
app.include_router(get_auth_router(security))
app.include_router(
    get_signup_router(security, BaseUserCreate, BaseUserRead[uuid.UUID])
)


@app.get("/me")
async def me(user: User = security.current_user()):
    return {"email": user.email}
```

## 5. Try it

```bash
uvicorn main:app

curl -X POST localhost:8000/auth/signup -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "password": "long enough"}'

curl -X POST localhost:8000/auth/login -H "Content-Type: application/json" \
  -d '{"login": "alice@example.com", "password": "long enough"}'

curl localhost:8000/me -H "Authorization: Bearer <access_token>"
```

!!! tip "Logout needs sessions"
    A JWT token is valid until it expires, even after logout. Turn on [sessions](sessions.md) to change that.

A larger example with roles, sessions and Alembic migrations is in `examples/sqlalchemy_app`.
