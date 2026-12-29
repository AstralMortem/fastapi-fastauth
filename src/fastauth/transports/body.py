import json

from fastapi import Request, Response


class BodyTransport:
    in_body = True

    def __init__(self, field_name: str):
        self._field_name = field_name

    async def extract(self, request: Request) -> str | None:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        token = body.get(self._field_name) if isinstance(body, dict) else None
        return token if isinstance(token, str) else None

    async def attach(self, response: Response, token: str) -> None:
        """The token is delivered in the response body"""

    async def clear(self, response: Response) -> None:
        """Nothing is stored in the response"""
