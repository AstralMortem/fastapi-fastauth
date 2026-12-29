from fastapi import Request, Response
import orjson


class BodyTransport:
    in_body = True

    def __init__(self, field_name: str):
        self._field_name = field_name

    async def extract(self, request: Request) -> str | None:
        ct = request.headers.get("Content-Type")
        if ct and "json" in ct.lower():
            try:
                body = orjson.loads(await request.body())
            except orjson.JSONDecodeError:
                return None
            return body.get(self._field_name) if isinstance(body, dict) else None
        return None

    async def attach(self, response: Response, token: str) -> None:
        """The token is delivered in the response body"""

    async def clear(self, response: Response) -> None:
        """Nothing is stored in the response"""
