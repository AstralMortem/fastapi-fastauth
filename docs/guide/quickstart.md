# Quick Start

This guide walks you through a minimal but complete setup: password login with JWT tokens stored in a SQLAlchemy database.

## 1. Define your models

```python
# models.py
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from fastauth.contrib.sqlalchemy.models import BaseUUIDUserMixin

class Base(DeclarativeBase):
    pass

class User(BaseUUIDUserMixin, Base):
    email: Mapped[str] = mapped_column(unique=True, index=True)
    hashed_password: Mapped[str]
    is_active: Mapped[bool] = mapped_column(default=True)
```

## 2. Create repositories

```python
# repositories.py
from fastauth.contrib.sqlalchemy.repositories import SAUserRepository
from .models import User
import uuid

class UserRepository(SAUserRepository[User, uuid.UUID]):
    model = User
```

## 3. Build the AuthService factory

FastAuth uses a **dependency factory** — a callable that FastAPI resolves per request. Wire your repositories and services together here.

```python
# dependencies.py
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import Depends
from fastauth import FastAuthSettings
from fastauth.integration.hooks import HookRegistry
from fastauth.services.auth import AuthService
from fastauth.services.identity import IdentityService
from fastauth.services.token import TokenService, TokenConfig
from fastauth.strategies.jwt import JWTStrategy
from fastauth.providers.password import PasswordProvider
from .repositories import UserRepository
from .database import get_session   # your AsyncSession dependency

def build_auth_service(
    settings: FastAuthSettings,          # injected by FastAuth
    hooks: HookRegistry,                 # injected by FastAuth
    session: AsyncSession = Depends(get_session),
) -> AuthService:
    user_repo = UserRepository(session)

    jwt_strategy = JWTStrategy(settings.jwt, sub_coerce_callback=str)

    token_svc = TokenService(
        access=TokenConfig(strategy=jwt_strategy, lifetime=settings.jwt.ACCESS_LIFETIME),
    )
    identity_svc = IdentityService(user_repo, identity_repo, autoregister=False)
    password_provider = PasswordProvider(
        user_repo,
        login_field=settings.USER_LOGIN_FIELD,
        password_field=settings.USER_PASSWORD_FIELD,
    )

    return AuthService(
        token_svc=token_svc,
        identity_svc=identity_svc,
        providers=[password_provider],
        hooks=hooks,
    )
```

## 4. Configure and create the FastAuth instance

```python
# auth.py
from fastauth import FastAuth, FastAuthSettings
from fastauth.conf import JWTSettings
from fastauth.transports.bearer import BearerTransport

settings = FastAuthSettings(
    jwt=JWTSettings(JWT_SECRET_KEY="change-me-in-production"),
)

security = FastAuth(
    settings=settings,
    auth_service_dep=build_auth_service,
    transports=BearerTransport(),
)
```

## 5. Add routes

```python
# main.py
from fastapi import FastAPI
from fastauth.integration.routers.auth_router import get_auth_router
from pydantic import BaseModel
from .auth import security

class LoginBody(BaseModel):
    login: str
    password: str

class TokenResponse(BaseModel):
    access_token: str

app = FastAPI()
app.include_router(get_auth_router(security, login_body=LoginBody))

@app.get("/me")
async def me(ctx = security.authenticated()):
    return {"user_id": str(ctx.principal.id)}
```

## 6. Test it

```bash
# Login
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"login": "alice@example.com", "password": "secret"}'

# Access protected route
curl http://localhost:8000/me \
  -H "Authorization: Bearer <access_token>"
```

---

!!! tip "Full working example"
    See the `examples/` directory in the repository for a complete runnable project with database migrations.