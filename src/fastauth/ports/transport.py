from typing import Callable, Protocol
from fastapi import Request, Response


class TokenTransport(Protocol):
    in_body: bool  # True if the token must be returned in the login response body
    scheme: Callable  # FastAPI security scheme, shown in the OpenAPI docs

    async def extract(self, request: Request) -> str | None: ...
    async def attach(self, response: Response, token: str) -> None: ...
    async def clear(self, response: Response) -> None: ...
