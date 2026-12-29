# Installation

```bash
pip install "fastapi-fastauth[sqlalchemy]"
```

Password login, JWT tokens and all routers except OAuth work without extras.

| Extra | When to use |
|-------|-------------|
| `sqlalchemy` | Ready to use models and repositories |
| `oauth` | OAuth login (Google, GitHub and others) |
| `redis` | Tokens stored in Redis |

FastAuth needs Python 3.12 or newer.
