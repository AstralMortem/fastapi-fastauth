from fastapi import Request, Response
from fastapi.security import HTTPBearer


class BearerTransport:
    in_body = True

    def __init__(self):
        self._token = HTTPBearer(auto_error=False)

    async def extract(self, request: Request) -> str | None:
        credentials = await self._token(request)
        if credentials is None:
            return None
        return credentials.credentials

    async def attach(self, response: Response, token: str) -> None:
        """The token is delivered in the response body"""

    async def clear(self, response: Response) -> None:
        """Nothing is stored in the response"""
