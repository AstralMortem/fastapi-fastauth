import uuid

import pytest
import pytest_asyncio
from fastapi import APIRouter, Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from preconfig.config import settings
from preconfig.db_session import get_session
from preconfig.models import Permission, Role
from preconfig.repositories import UserRepository
from preconfig.schema import UserRead, UserUpdate
from preconfig.security import security
from preconfig.services import AuthService, get_auth_service

from fastauth import FastAuth
from fastauth.routes import get_auth_router, get_users_router
from fastauth.schemas.auth import TokenResponse
from fastauth.transport import CookieTransport
from fastauth.utils.jwt_helper import to_jwt_payload
from fastauth.utils.password import PasswordHelper


@pytest_asyncio.fixture()
async def user(get_test_session):
    name = uuid.uuid4().hex
    role = Role(name=name, permissions=[Permission(resource=name, action="read")])
    return await UserRepository(get_test_session).create(
        {
            "email": f"{name}@example.com",
            "hashed_password": PasswordHelper().hash("pass"),
            "roles": [role],
        }
    )


async def login(client, email):
    response = await client.post(
        "/api/auth/login", data={"username": email, "password": "pass"}
    )
    assert response.status_code == 200, response.text
    return response.json()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_login_me_refresh(client, user):
    tokens = await login(client, user.email)
    for name in ("access_token", "refresh_token"):
        payload = to_jwt_payload(
            settings, tokens[name], audience=settings.ACCESS_TOKEN_AUDIENCE
        )
        assert payload.exp is not None

    me = await client.get("/api/users/me", headers=bearer(tokens["access_token"]))
    assert me.json()["id"] == str(user.id)

    refreshed = await client.post(
        "/api/auth/refresh", headers=bearer(tokens["refresh_token"])
    )
    assert refreshed.status_code == 200
    me = await client.get(
        "/api/users/me", headers=bearer(refreshed.json()["access_token"])
    )
    assert me.status_code == 200


@pytest.mark.asyncio
async def test_inactive_user_cannot_login(client, user, get_test_session):
    email = user.email
    await UserRepository(get_test_session).update(user, {"is_active": False})
    response = await client.post(
        "/api/auth/login", data={"username": email, "password": "pass"}
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_patch_me(client, user, get_test_session):
    email = user.email
    headers = bearer((await login(client, email))["access_token"])
    new_email = f"new-{email}"
    response = await client.patch(
        "/api/users/me",
        headers=headers,
        json={"email": new_email, "is_active": False, "roles": ["USER"]},
    )
    assert response.status_code == 200
    assert response.json()["email"] == new_email
    assert response.json()["is_active"] is True
    await get_test_session.refresh(user)
    assert [r.name for r in user.roles] != ["USER"]

    # keeping your own email is fine, taking someone else's is not
    same = await client.patch(
        "/api/users/me", headers=headers, json={"email": new_email}
    )
    assert same.status_code == 200
    await UserRepository(get_test_session).create(
        {"email": f"other-{email}", "hashed_password": "x"}
    )
    taken = await client.patch(
        "/api/users/me", headers=headers, json={"email": f"other-{email}"}
    )
    assert taken.status_code == 400


@pytest.mark.asyncio
async def test_require_permission(client, test_app, user):
    name = user.roles[0].name

    @test_app.get("/allowed")
    async def allowed(_=Depends(security.require_permission(f"{name}:read"))):
        return "ok"

    @test_app.get("/denied")
    async def denied(_=Depends(security.require_permission(f"{name}:write"))):
        return "ok"

    headers = bearer((await login(client, user.email))["access_token"])
    assert (await client.get("/allowed", headers=headers)).status_code == 200
    assert (await client.get("/denied", headers=headers)).status_code == 403


@pytest.mark.asyncio
async def test_verify(client, user, get_test_session):
    service = AuthService(settings, UserRepository(get_test_session), None)
    token = await service.request_verification(user.email)
    response = await client.post(f"/api/auth/verify/{token}")
    assert response.status_code == 200
    assert response.json()["is_verified"] is True


@pytest.mark.asyncio
async def test_cookie_flow(user, get_test_session):
    cookie_security = FastAuth(settings, get_auth_service, CookieTransport(settings))
    app = FastAPI()
    router = APIRouter()
    router.include_router(get_auth_router(cookie_security))
    router.include_router(get_users_router(cookie_security, UserRead, UserUpdate))
    app.include_router(router)
    app.dependency_overrides[get_session] = lambda: get_test_session

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://test"
    ) as client:
        response = await client.post(
            "/auth/login", json={"username": user.email, "password": "pass"}
        )
        assert response.status_code == 204
        for cookie in response.headers.get_list("set-cookie"):
            assert "HttpOnly" in cookie and "Secure" in cookie
        assert (await client.get("/users/me")).status_code == 200
        assert (await client.post("/auth/refresh")).status_code == 204
        assert (await client.post("/auth/logout")).status_code == 204
        assert not client.cookies


def test_cookie_flags_are_configurable(mock_settings):
    mock_settings.COOKIE_SECURE = False
    response = CookieTransport(mock_settings).login_response(
        TokenResponse(access_token="a", refresh_token="r", expires_in=1)
    )
    assert "Secure" not in response.headers["set-cookie"]


@pytest.mark.asyncio
async def test_repository_delete(user, get_test_session):
    repo, pk = UserRepository(get_test_session), user.id
    await repo.delete(user)
    assert await repo.get_by_pk(pk) is None
