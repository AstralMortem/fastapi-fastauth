from fastapi import Request
from fastapi.security import APIKeyQuery


class QueryTransport:
    def __init__(self, query_name: str):
        self._query = APIKeyQuery(name=query_name, auto_error=False)

    async def extract(self, request: Request) -> str | None:
        return await self._query(request)
