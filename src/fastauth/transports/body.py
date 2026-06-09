from fastapi import Request, Response
import orjson


class BodyTransport:
    def __init__(self, field_name: str):
        self._field_name = field_name

    async def extract(self, request: Request) -> str | None:
        ct = request.headers.get("Content-Type")
        if ct and "json" in ct.lower():
            body = dict(orjson.loads(await request.body()))
            return body.get(self._field_name, None)
        return None
