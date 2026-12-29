from fastapi import Request, Response
from fastapi.security import HTTPBearer


class BearerTransport:
    in_body = True

    def __init__(self):
        self.scheme = HTTPBearer(auto_error=False)

    async def extract(self, request: Request) -> str | None:
        credentials = await self.scheme(request)
        return credentials.credentials if credentials else None

    async def attach(self, response: Response, token: str) -> None:
        """The token is delivered in the response body"""

    async def clear(self, response: Response) -> None:
        """Nothing is stored in the response"""
