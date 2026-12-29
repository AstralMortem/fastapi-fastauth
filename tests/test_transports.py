import json
import pytest
from fastapi import Request
from fastauth.transports.bearer import BearerTransport
from fastauth.transports.body import BodyTransport
from fastauth.transports.cookie import CookieTransport
from fastauth.conf import CookieSettings
from fastapi import Response
from http.cookies import SimpleCookie

from fastauth.transports.query import QueryTransport


@pytest.mark.asyncio
class TestBearerTransport:
    def mock_request(self, headers: dict | None = None):
        cls = type("Request", (), {"headers": headers or {}})
        return cls

    def get_transport(self):
        return BearerTransport()

    async def test_valid_bearer_token(self):
        req = self.mock_request({"Authorization": "Bearer test_token"})
        transport = self.get_transport()

        response = await transport.extract(req)
        assert response is not None
        assert response == "test_token"

    async def test_invalid_bearer_token(self):
        req = self.mock_request({"Authorization": "NotBearer test_token"})
        transport = self.get_transport()
        response = await transport.extract(req)
        assert response is None

    async def test_empty_header_token(self):
        req = self.mock_request({"Authorization": ""})
        transport = self.get_transport()
        response = await transport.extract(req)
        assert response is None


@pytest.mark.asyncio
class TestCookieTransport:
    def mock_request(self, cookies: dict | None = None):
        cls = type("Request", (), {"cookies": cookies or {}})
        return cls

    def mock_response(self):
        return Response()

    def get_cookie_config(self):
        return CookieSettings()

    def get_transport(self, cookie_name: str = "cookie", max_age: int = 10):
        return CookieTransport(
            self.get_cookie_config(), cookie_name=cookie_name, max_age=max_age
        )

    async def test_valid_cookie_token(self):
        req = self.mock_request({"cookie": "token"})
        transport = self.get_transport()
        res = await transport.extract(req)
        assert res is not None
        assert res == "token"

    async def test_named_cookie(self):
        req = self.mock_request({"not_cookie": "token"})
        transport = self.get_transport()
        res = await transport.extract(req)
        assert res is None

    async def test_empty_cookie(self):
        req = self.mock_request({"cookie": ""})
        transport = self.get_transport()
        res = await transport.extract(req)
        assert res is None

    async def test_attach_cookie(self):
        cfg = self.get_cookie_config()
        resp = self.mock_response()
        transport = self.get_transport()
        res = await transport.attach(resp, "token")
        assert res is resp
        assert "Set-Cookie" in res.headers
        cookie = SimpleCookie()
        cookie.load(res.headers.get("Set-Cookie"))
        cookie = cookie.get("cookie")
        assert cookie.value == "token"
        assert cookie["path"] == cfg.PATH
        assert cookie["domain"] == "" if cfg.DOMAIN is None else cfg.DOMAIN

    async def test_clear_cookie(self):
        resp = self.mock_response()
        transport = self.get_transport()
        res = await transport.clear(resp)
        assert res is resp
        assert "Set-Cookie" in res.headers
        cookie = SimpleCookie()
        cookie.load(res.headers.get("Set-Cookie"))
        cookie = cookie.get("cookie")
        assert cookie.value == ""


@pytest.mark.asyncio
class TestQueryTransport:
    def mock_request(self, field: str, value: str):
        return type(
            "Request",
            (Request,),
            {"scope": {"type": "http"}, "query_params": {field: value}},
        )

    def get_transport(self, param_name: str = "token"):
        return QueryTransport(param_name)

    async def test_valid_query_token(self):
        req = self.mock_request("token", "123")
        transport = self.get_transport()
        resp = await transport.extract(req)
        assert resp == "123"

    async def test_invalid_query_token(self):
        req = self.mock_request("no_token", "123")
        transport = self.get_transport()
        resp = await transport.extract(req)
        assert resp is None


@pytest.mark.asyncio
class TestBodyTransport:
    def mock_request(self, body):
        async def body_f(self):
            return json.dumps(body).encode()

        return type(
            "Request",
            (),
            {"headers": {"Content-Type": "application/json"}, "body": body_f},
        )()

    def get_transport(self, field_name: str):
        return BodyTransport(field_name)

    async def test_valid_body_token(self):
        req = self.mock_request({"token": "123"})
        transport = self.get_transport("token")
        resp = await transport.extract(req)
        assert resp == "123"

    async def test_invalid_body_token(self):
        req = self.mock_request({})
        transport = self.get_transport("token")
        resp = await transport.extract(req)
        assert resp is None


def test_cookie_settings_ignore_shell_path(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    assert CookieSettings().PATH == "/"


@pytest.mark.asyncio
async def test_default_cookie_is_not_expired():
    response = await CookieTransport(CookieSettings(), "c").attach(Response(), "t")
    assert "max-age" not in response.headers["set-cookie"].lower()
