# FastAuth
<p align="center">
  <img src="https://raw.githubusercontent.com/AstralMortem/fastauth/master/logo.png?sanitize=true" alt="FastAuth">
</p>

<p align="center">
    <em>Ready-to-use customizable solution for FastAPI with Authentication, Authorization(RBAC) and OAuth2 support</em>
</p>

---
## About

[![CI](https://github.com/AstralMortem/fastauth/actions/workflows/ci.yaml/badge.svg)](https://github.com/AstralMortem/fastauth/actions/workflows/ci.yaml)
[![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/AstralMortem/fastauth/docs.yaml?label=Docs)](https://astralmortem.github.io/fastauth/)
[![codecov](https://codecov.io/github/AstralMortem/fastapi-fastauth/graph/badge.svg?token=SI6ND9SIPU)](https://codecov.io/github/AstralMortem/fastapi-fastauth)
[![PyPI - Version](https://img.shields.io/pypi/v/fastapi-fastauth)](https://pypi.org/project/fastapi-fastauth/)
[![PyPI - Downloads](https://img.shields.io/pypi/dm/fastapi-fastauth)](https://pypi.org/project/fastapi-fastauth/)


Here’s a ready-to-use, customizable solution for FastAPI with Authentication, Authorization (RBAC), and OAuth2 support.
This solution provides token based authentication(JWT, Redis, DB), role-based access control, and OAuth2 integration.
Highly inspired by [FastAPI Users](https://github.com/fastapi-users/fastapi-users) and [AuthX](https://github.com/yezz123/authx/tree/main):

* **Documentation**: <https://astralmortem.github.io/fastapi-fastauth/>
* **Source Code**: <https://github.com/AstralMortem/fastapi-fastauth>
---

## Upgrading to 1.1.3

Security release, please upgrade. In 1.1.2 and older, tokens were issued without an expiration date.

* Tokens now expire, and tokens issued by older versions are rejected, so users have to log in once more.
* `SECRET_KEY` must be set.
* `ALLOW_INACTIVE_USERS` is `False` by default, even with `DEBUG=True`.
* Auth cookies are `Secure` and `HttpOnly` by default. On plain HTTP set `COOKIE_SECURE=False`.
* OAuth login must finish in the browser that started it, which is checked with a cookie. A frontend on another
  origin has to call `/authorize` with `credentials: "include"`, and CORS has to allow credentials.
* OAuth login rejects inactive and unverified users by the same rules as password login.

`DEBUG` is still `True` by default, which lets unverified users log in. Set `DEBUG=False` in production.

v2.0 will have a different API. To stay on this version, pin `fastapi-fastauth<2`.

## Features

* [x] Authentication:
    * [x] Access and Refresh Token Dependencies
    * [x] Different Token Strategy(JWT, Redis, Database)
    * [x] Different Token locations(Header, Cookie, Query, etc.)
* [x] Authorization:
    * [x] Roles and Permission support
    * [x] OAuth2 support
* [x] User Management:
    * [x] User Model protocol
    * [x] Service-Repository pattern for flexible customization
    * [x] Popular ORM support:
        * [x] SQLAlchemy support
        * [ ] Beanie
        * [ ] Tortoise ORM
