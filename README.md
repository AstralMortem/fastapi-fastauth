# FastAuth
<p align="center">
  <img src="https://raw.githubusercontent.com/AstralMortem/fastauth/master/logo.png?sanitize=true" alt="FastAuth">
</p>

<p align="center">
    <em>Ready-to-use customizable solution for FastAPI with Authentication, Authorization(RBAC) and MultiProvider support</em>
</p>

---
## About

[![CI](https://github.com/AstralMortem/fastauth/actions/workflows/ci.yaml/badge.svg)](https://github.com/AstralMortem/fastauth/actions/workflows/ci.yaml)
[![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/AstralMortem/fastauth/docs.yaml?label=Docs)](https://astralmortem.github.io/fastauth/)
[![codecov](https://codecov.io/github/AstralMortem/fastapi-fastauth/graph/badge.svg?token=SI6ND9SIPU)](https://codecov.io/github/AstralMortem/fastapi-fastauth)
[![PyPI - Version](https://img.shields.io/pypi/v/fastapi-fastauth)](https://pypi.org/project/fastapi-fastauth/)
[![PyPI - Downloads](https://img.shields.io/pypi/dm/fastapi-fastauth)](https://pypi.org/project/fastapi-fastauth/)


Here’s a ready-to-use, customizable solution for FastAPI with Authentication, Authorization (RBAC), and OAuth2 support.
This solution provides token based authentication (JWT, Redis, DB), role-based access control, and OAuth2 integration.
Highly inspired by [FastAPI Users](https://github.com/fastapi-users/fastapi-users) and [AuthX](https://github.com/yezz123/authx/tree/main):

* **Documentation**: <https://astralmortem.github.io/fastapi-fastauth/>
* **Source Code**: <https://github.com/AstralMortem/fastapi-fastauth>
---

## v1 -> v2

v2 has a new, simpler API. See the [migration guide](https://astralmortem.github.io/fastapi-fastauth/guide/migration/).
Your v1 tables and passwords keep working.

v1 only gets security fixes, its code is in the [v1.0 branch](https://github.com/AstralMortem/fastapi-fastauth/tree/v1.0).
To stay on it, pin `fastapi-fastauth<2`.

## Quick look

```python
async def get_auth_service(db: SessionDep):
    return AuthService(settings, UserRepository(db))

security = FastAuth(settings, get_auth_service, BearerTransport())

app.include_router(get_auth_router(security))

@app.get("/me")
async def me(user: User = security.current_user()):
    return user.email
```

## Features

* [x] Authentication:
    * [x] Password, OAuth2, magic link, or your own provider
    * [x] Access and refresh tokens (JWT, Redis, database)
    * [x] Bearer and cookie transports
    * [x] Server side sessions, log out everywhere, stolen refresh token detection
    * [x] Two-factor login with authenticator apps (TOTP)
    * [x] Hooks, for example to limit login attempts
* [x] Accounts: signup, email verification, password reset, `/me`
* [x] Authorization: roles and permissions (RBAC)
* [x] Database:
    * [x] SQLAlchemy models and repositories
    * [x] Any other database, by writing a few repository methods
