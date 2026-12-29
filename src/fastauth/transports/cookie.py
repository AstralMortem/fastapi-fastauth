from fastapi import Request, Response
from fastapi.security import APIKeyCookie

from ..conf import FastAuthSettings


class CookieTransport:
    in_body = False

    def __init__(self, settings: FastAuthSettings, *, refresh: bool = False):
        if refresh:
            self._name = settings.COOKIE_REFRESH_TOKEN_NAME
            self._max_age = settings.REFRESH_TOKEN_EXPIRE_SECONDS
        else:
            self._name = settings.COOKIE_ACCESS_TOKEN_NAME
            self._max_age = settings.ACCESS_TOKEN_EXPIRE_SECONDS
        self._options = {
            "path": settings.COOKIE_PATH,
            "domain": settings.COOKIE_DOMAIN,
            "secure": settings.COOKIE_SECURE,
            "httponly": settings.COOKIE_HTTPONLY,
            "samesite": settings.COOKIE_SAMESITE,
        }
        self.scheme = APIKeyCookie(name=self._name, auto_error=False)

    async def extract(self, request: Request) -> str | None:
        return await self.scheme(request)

    async def attach(self, response: Response, token: str) -> None:
        response.set_cookie(self._name, token, max_age=self._max_age, **self._options)

    async def clear(self, response: Response) -> None:
        response.delete_cookie(self._name, **self._options)
