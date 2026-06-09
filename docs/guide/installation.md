# Installation

FastAuth is available on PyPI. Install the base package and any extras you need.

## Base

```bash
pip install fastapi-fastauth
```

The base package includes the core library, JWT strategy, and all built-in transports. It requires FastAPI and Pydantic v2.

## Extras

| Extra | Installs | When to use |
|-------|----------|-------------|
| `jwt` | `PyJWT` | JWT token strategy (usually already included) |
| `redis` | `redis[asyncio]`, `orjson` | Redis opaque token strategy |
| `sqlalchemy` | `sqlalchemy[asyncio]` | SQLAlchemy models and repositories |
| `oauth` | `httpx-oauth` | OAuth providers (Google, GitHub, etc.) |
| `argon2` | `argon2-cffi` | Argon2 password hashing (recommended) |

Install multiple extras at once:

```bash
pip install "fastapi-fastauth[sqlalchemy,oauth,argon2]"
```

## Requirements

- Python ≥ 3.12
- FastAPI ≥ 0.100
- Pydantic ≥ 2.0

## Verify Installation

```python
import fastauth
print(fastauth.__version__)
```