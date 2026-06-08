from fastapi import Request, Response

from ..types.transport import BaseTokenTransport
from fastapi.security import APIKeyQuery


class QueryTransport(BaseTokenTransport):
    def __init__(self, query_name: str):
        self._query = APIKeyQuery(name=query_name, auto_error=False)

    async def extract(self, request: Request) -> str | None:
        return await self._query(request)

    async def attach(self, response: Response, token: str) -> Response:
        return response

    async def clear(self, response: Response) -> Response:
        return response
