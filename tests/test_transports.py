import json

import pytest
from fastapi import Request, Response

from fastauth import FastAuthSettings
from fastauth.transports.bearer import BearerTransport
from fastauth.transports.body import BodyTransport
from fastauth.transports.cookie import CookieTransport

settings = FastAuthSettings(SECRET_KEY="x" * 32)


def make_request(headers=None, body=b""):
    async def receive():
        return {"type": "http.request", "body": body}

    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request({"type": "http", "headers": raw}, receive)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "header, token", [("Bearer abc", "abc"), ("Basic abc", None), ("", None)]
)
async def test_bearer(header, token):
    request = make_request({"Authorization": header})
    assert await BearerTransport().extract(request) == token


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body, token",
    [
        (json.dumps({"token": "abc"}).encode(), "abc"),
        (b"{}", None),
        (b'{"token": 1}', None),
        (b"[]", None),
        (b"not json", None),
        (b"\xff", None),
        (b"", None),
    ],
)
async def test_body(body, token):
    assert await BodyTransport("token").extract(make_request(body=body)) == token


@pytest.mark.asyncio
async def test_cookie():
    settings = FastAuthSettings(SECRET_KEY="x" * 32, COOKIE_PATH="/api")
    access, refresh = CookieTransport(settings), CookieTransport(settings, refresh=True)
    request = make_request({"Cookie": "access_token=a; refresh_token=r"})
    assert await access.extract(request) == "a"
    assert await refresh.extract(request) == "r"
    assert await access.extract(make_request()) is None

    response = Response()
    await access.attach(response, "a")
    await refresh.clear(response)
    attached, cleared = response.headers.getlist("set-cookie")
    assert attached.startswith("access_token=a;") and "Max-Age=900" in attached
    assert cleared.startswith('refresh_token="";') and "Max-Age=0" in cleared
    for cookie in (attached, cleared):
        # A browser only clears a cookie with the same path
        for flag in ("HttpOnly", "Secure", "SameSite=lax", "Path=/api"):
            assert flag in cookie


def test_settings_ignore_shell_path(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    assert FastAuthSettings(SECRET_KEY="x" * 32).COOKIE_PATH == "/"
