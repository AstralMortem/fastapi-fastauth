from fastapi import Request, Response
from ..conf import CookieSettings
from fastapi.security import APIKeyCookie


class CookieTransport:
    in_body = False

    def __init__(
        self,
        cookie_config: CookieSettings,
        cookie_name: str,
        max_age: int | None = None,
    ):
        self._cookie = APIKeyCookie(name=cookie_name, auto_error=False)
        self.config = cookie_config
        self._max_age = max_age or self.config.MAX_AGE
        self._cookie_name = cookie_name

    async def extract(self, request: Request) -> str | None:
        return await self._cookie(request)

    async def attach(self, response: Response, token: str):
        response.set_cookie(
            key=self._cookie_name,
            value=str(token),
            max_age=self._max_age,
            path=self.config.PATH,
            domain=self.config.DOMAIN,
            secure=self.config.SECURE,
            httponly=self.config.HTTPONLY,
            samesite=self.config.SAMESITE,
        )
        return response

    async def clear(self, response: Response):
        response.delete_cookie(
            key=self._cookie_name,
            path=self.config.PATH,
            domain=self.config.DOMAIN,
            secure=self.config.SECURE,
            httponly=self.config.HTTPONLY,
            samesite=self.config.SAMESITE,
        )
        return response
