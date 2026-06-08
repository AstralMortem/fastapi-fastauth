from fastapi import Request, Response
from fastapi.security import HTTPBearer
from ..types.transport import BaseTokenTransport


class BearerTransport(BaseTokenTransport):
    def __init__(self):
        self._token = HTTPBearer(auto_error=False)

    async def extract(self, request: Request) -> str | None:
        credentials = await self._token(request)
        if credentials is None:
            return None
        return credentials.credentials

    async def attach(self, response: Response, token: str) -> Response:
        return response

    async def clear(self, response: Response) -> Response:
        return response
