from fastapi import Request, Response
from fastapi.security import APIKeyQuery


class QueryTransport:
    in_body = True

    def __init__(self, query_name: str):
        self._query = APIKeyQuery(name=query_name, auto_error=False)

    async def extract(self, request: Request) -> str | None:
        return await self._query(request)

    async def attach(self, response: Response, token: str) -> None:
        """The token is delivered in the response body"""

    async def clear(self, response: Response) -> None:
        """Nothing is stored in the response"""
