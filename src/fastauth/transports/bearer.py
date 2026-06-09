from fastapi import Request, Response
from fastapi.security import HTTPBearer


class BearerTransport:
    def __init__(self):
        self._token = HTTPBearer(auto_error=False)

    async def extract(self, request: Request) -> str | None:
        credentials = await self._token(request)
        if credentials is None:
            return None
        return credentials.credentials
