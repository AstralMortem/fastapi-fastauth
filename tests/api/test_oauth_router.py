import uuid
from urllib.parse import parse_qs, urlparse

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from preconfig.db_session import get_session
from preconfig.repositories import UserRepository
from preconfig.security import security

from fastauth.exceptions import set_exception_handler
from fastauth.routes import get_oauth_router


class FakeOAuth:
    name = "google"

    def __init__(self):
        self.account = uuid.uuid4().hex

    async def get_authorization_url(self, redirect_uri, state, scopes):
        return f"https://idp/auth?state={state}"

    async def get_access_token(self, code, redirect_uri, code_verifier=None):
        return {"access_token": "provider-token"}

    async def get_id_email(self, token):
        return self.account, f"{self.account}@example.com"


@pytest.fixture
def oauth():
    return FakeOAuth()


@pytest_asyncio.fixture
async def oauth_client(oauth, get_test_session):
    app = FastAPI()
    set_exception_handler(app)
    app.include_router(get_oauth_router(security, oauth))
    app.dependency_overrides[get_session] = lambda: get_test_session
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://test"
    ) as client:
        yield client


async def start(client):
    response = await client.get("/auth/authorize")
    assert response.status_code == 200
    url = response.json()["authorization_url"]
    return {"code": "c", "state": parse_qs(urlparse(url).query)["state"][0]}


@pytest.mark.asyncio
async def test_oauth_login(oauth_client):
    for _ in range(2):  # signup, then login with the same account
        response = await oauth_client.get(
            "/auth/callback", params=await start(oauth_client)
        )
        assert response.status_code == 200
        assert response.json()["access_token"]
        assert not oauth_client.cookies


@pytest.mark.asyncio
async def test_state_is_bound_to_browser(oauth_client):
    params = await start(oauth_client)
    oauth_client.cookies.clear()  # the victim opens the attacker's link
    response = await oauth_client.get("/auth/callback", params=params)
    assert response.status_code == 400

    await start(oauth_client)  # the victim has a cookie from another login
    response = await oauth_client.get("/auth/callback", params=params)
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_inactive_user(oauth_client, oauth, get_test_session):
    params = await start(oauth_client)
    await oauth_client.get("/auth/callback", params=params)
    users = UserRepository(get_test_session)
    user = await users.get_by_field("email", f"{oauth.account}@example.com")
    await users.update(user, {"is_active": False})
    response = await oauth_client.get(
        "/auth/callback", params=await start(oauth_client)
    )
    assert response.status_code == 401
