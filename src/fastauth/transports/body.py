from fastapi import Request, Response
import json
from ..types.transport import BaseTokenTransport


class BodyTransport(BaseTokenTransport):
    def __init__(self, field_name: str):
        self._field_name = field_name

    async def extract(self, request: Request) -> str | None:
        ct = request.headers.get("Content-Type")
        if ct and "json" in ct.lower():
            body = dict(json.loads(await request.body()))
            return body.get(self._field_name, None)
        return None

    async def attach(self, response: Response, token: str) -> Response:
        return response

    async def clear(self, response: Response) -> Response:
        return response
