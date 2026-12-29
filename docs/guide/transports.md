# Transports

## Bearer

```python
security = FastAuth(settings, get_auth_service, BearerTransport())
```

Tokens are returned in the JSON body of the login. The client sends the access token as `Authorization: Bearer <token>` and the refresh token as `{"refresh_token": "..."}` to `/auth/refresh` and `/auth/logout`.

## Cookies

```python
from fastauth.transports.cookie import CookieTransport

security = FastAuth(settings, get_auth_service, CookieTransport(settings))
```

Both tokens are in `HttpOnly`, `Secure`, `SameSite=lax` cookies and not in the body. Over plain HTTP set `COOKIE_SECURE=False`.

## Both

Access token in the header, refresh token in a cookie:

```python
security = FastAuth(
    settings,
    get_auth_service,
    BearerTransport(),
    CookieTransport(settings, refresh=True),
)
```

## Your own

```python
from fastapi.security import APIKeyHeader

class HeaderTransport:
    in_body = True  # return the token in the login response
    scheme = APIKeyHeader(name="X-Token", auto_error=False)  # for the OpenAPI docs

    async def extract(self, request: Request) -> str | None:
        return request.headers.get("X-Token")

    async def attach(self, response: Response, token: str) -> None: ...
    async def clear(self, response: Response) -> None: ...
```
