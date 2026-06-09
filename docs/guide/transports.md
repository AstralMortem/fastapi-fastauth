# Transports

A **transport** determines *where* in an HTTP request/response the token lives. All transports satisfy the `TokenTransport` protocol:

```python
class TokenTransport(Protocol):
    async def extract(self, request: Request) -> str | None: ...
    async def attach(self, response: Response, token: str) -> None: ...
    async def clear(self, response: Response) -> None: ...
```

---

## BearerTransport

Reads and writes tokens in the `Authorization: Bearer <token>` header. The standard choice for API-first applications and mobile clients.

```python
from fastauth.transports.bearer import BearerTransport

transport = BearerTransport()
```

`attach()` does nothing for Bearer transport — token delivery is the client's responsibility (your login response body should include the token). Use the built-in auth router, which returns tokens in the response body.

---

## CookieTransport

Reads tokens from cookies; sets `Set-Cookie` on login. Best for browser-based applications where JavaScript storage is undesirable.

```python
from fastauth.transports.cookie import CookieTransport
from fastauth.conf import CookieSettings

transport = CookieTransport(
    cookie_config=CookieSettings(
        SECURE=True,
        HTTPONLY=True,
        SAMESITE="lax",
    ),
    cookie_name="access_token",
    max_age=900,    # optional override; defaults to CookieSettings.MAX_AGE
)
```

`clear()` deletes the cookie (useful in logout handlers).

---

## QueryTransport

Reads the token from a URL query parameter. Useful for WebSocket connections or download links where headers are inconvenient.

```python
from fastauth.transports.query import QueryTransport

transport = QueryTransport(query_name="token")
# Reads from: GET /ws?token=<token>
```

!!! warning "Security consideration"
    Query parameter tokens can appear in server logs and browser history. Use only where header-based transports are impractical, and keep token lifetimes short.

---

## BodyTransport

Reads the token from a JSON request body field. Parses `Content-Type: application/json` bodies.

```python
from fastauth.transports.body import BodyTransport

transport = BodyTransport(field_name="access_token")
```

---

## Dual Transports (Access + Refresh)

Pass a tuple of two transports to `FastAuth` to handle access and refresh tokens separately:

```python
from fastauth.transports.bearer import BearerTransport
from fastauth.transports.cookie import CookieTransport

security = FastAuth(
    settings=settings,
    auth_service_dep=build_auth_service,
    transports=(
        BearerTransport(),              # access token via Authorization header
        CookieTransport(cookie_cfg, "refresh_token", max_age=86400),  # refresh via cookie
    ),
)
```

When a single transport is passed, it handles access tokens only. Refresh tokens are then extracted via the `Body()` parameter in the built-in refresh route.

---

## Writing a Custom Transport

Implement the three methods:

```python
from fastapi import Request, Response

class HeaderTransport:
    def __init__(self, header_name: str):
        self._header = header_name

    async def extract(self, request: Request) -> str | None:
        return request.headers.get(self._header)

    async def attach(self, response: Response, token: str) -> None:
        response.headers[self._header] = token

    async def clear(self, response: Response) -> None:
        response.headers.pop(self._header, None)
```