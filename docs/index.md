# FastAuth

<p align="center">
  <img src="https://raw.githubusercontent.com/AstralMortem/fastauth/master/logo.png?sanitize=true" alt="FastAuth">
</p>

**FastAuth** is a flexible, production-ready authentication and authorization library for [FastAPI](https://fastapi.tiangolo.com/). It provides a clean, composable architecture for handling login flows, token strategies, OAuth, RBAC, and sessions.

---

## Key Features

- 🔑 **Multiple auth providers** — password, OAuth (any `httpx-oauth` provider), magic link
- 🎟️ **Pluggable token strategies** — JWT, Redis opaque tokens, or database-backed tokens
- 🚀 **Flexible transports** — Bearer header, Cookie, Query param, or request Body
- 🛡️ **RBAC** — roles and permissions with custom matchers
- 🔗 **Session management** — server-side sessions with revocation
- 🪝 **Lifecycle hooks** — `on_login`, `on_logout`, `on_refresh`, `on_register`
- 🔌 **SQLAlchemy contrib** — ready-made models, repositories, and strategies

---

## At a Glance

```python
from fastapi import FastAPI
from fastauth import FastAuth, FastAuthSettings
from fastauth.strategies.jwt import JWTStrategy
from fastauth.transports.bearer import BearerTransport
from fastauth.conf import JWTSettings

settings = FastAuthSettings(
    jwt=JWTSettings(JWT_SECRET_KEY="super-secret")
)

security = FastAuth(
    settings=settings,
    auth_service_dep=build_auth_service,   # your factory
    transports=BearerTransport(),
)

app = FastAPI()

@app.get("/me")
async def me(ctx = security.authenticated()):
    return {"user_id": ctx.principal.id}
```

---

## Navigation

| Section | What you'll find |
|---------|-----------------|
| [Getting Started](guide/installation.md) | Install, quick-start, and configuration reference |
| [Core Concepts](guide/auth-flow.md) | Deep dives into each moving part |
| [SQLAlchemy Integration](contrib/sqlalchemy.md) | Drop-in models and repositories |
| [Reference](reference/fastauth.md) | Full API reference |