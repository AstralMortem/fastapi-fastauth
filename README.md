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
This solution provides token based authentication(JWT, Redis, DB), role-based access control, and OAuth2 integration.
Highly inspired by [FastAPI Users](https://github.com/fastapi-users/fastapi-users) and [AuthX](https://github.com/yezz123/authx/tree/main):

* **Documentation**: <https://astralmortem.github.io/fastapi-fastauth/>
* **Source Code**: <https://github.com/AstralMortem/fastapi-fastauth>
---

## V1.0 -> v2.0

### fastapi-fastauth v1.0 is deprecated and will not be supported, if you need old code, go to [v1.0 branch](https://github.com/AstralMortem/fastapi-fastauth/tree/v1.0)!!!



## Features

* [x] Authentication:
    * [x] Access and Refresh Token Dependencies with separated store strategy for each(JWT, Redis, Database)
    * [x] Different Auth providers(Password, OAuth2, MagicLink and own, just extend `BaseAuthProvider` class)
    * [x] Different Token Transports(Header, Cookie, Query)
    * [x] Server sessions support
* [x] Authorization:
    * [x] Roles and Permission support(RBAC)
    * [] Policies support (ABAC)
* [x] DB Management:
    * [x] Multi layered Service-Repository architecture
    * [x] Ready to use ORM model mixins
    * [x] Ready to use ORM repositories mixins
    * [x] Popular ORM support:
        * [x] SQLAlchemy support
        * [ ] Beanie
        * [ ] Tortoise ORM
