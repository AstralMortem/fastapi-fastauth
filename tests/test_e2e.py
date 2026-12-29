"""Real app, real routers, real database. Nothing is mocked except the OAuth provider."""

import uuid
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from fastauth import AuthService, FastAuth, FastAuthError, FastAuthSettings
from fastauth.contrib.sqlalchemy.models import (
    BaseIdentityMixin,
    BasePermissionMixin,
    BaseRoleMixin,
    BaseRolePermissionRelMixin,
    BaseSessionMixin,
    BaseTokenMixin,
    BaseUserExtraPermissionMixin,
    BaseUserRoleRelMixin,
    BaseUUIDUserMixin,
    RelatedUUIDUserMixin,
    TwoFactorUserMixin,
)
from fastauth.contrib.sqlalchemy.repositories import (
    SAIdentityRepository,
    SAPermissionRepository,
    SARoleRepository,
    SASessionRepository,
    SATokenRepository,
    SAUserRepository,
)
from fastauth.contrib.sqlalchemy.strategy import SAStrategy
from fastauth.core.exceptions import TooManyRequests
from fastauth.providers.oauth import OAuthProvider
from fastauth.routes import (
    get_auth_router,
    get_reset_password_router,
    get_sessions_router,
    get_signup_router,
    get_two_factor_router,
    get_users_router,
    get_verification_router,
)
from fastauth.routes.oauth import get_oauth_router
from fastauth.schemas import BaseUserCreate, BaseUserRead, BaseUserUpdate
from fastauth.transports.bearer import BearerTransport
from fastauth.transports.cookie import CookieTransport
from fastauth.utils import totp
from fastauth.utils.passwords import default_hasher


class Base(DeclarativeBase):
    pass


class RolePermission(BaseRolePermissionRelMixin, Base):
    pass


class UserRole(RelatedUUIDUserMixin, BaseUserRoleRelMixin[uuid.UUID], Base):
    pass


class UserPermission(RelatedUUIDUserMixin, BaseUserExtraPermissionMixin, Base):
    pass


class Permission(BasePermissionMixin, Base):
    pass


class Role(BaseRoleMixin, Base):
    permissions: Mapped[list[Permission]] = relationship(
        secondary=RolePermission.__table__
    )


class User(TwoFactorUserMixin, BaseUUIDUserMixin, Base):
    email: Mapped[str]
    hashed_password: Mapped[str | None]
    is_active: Mapped[bool] = mapped_column(default=True)
    is_verified: Mapped[bool] = mapped_column(default=False)
    roles: Mapped[list[Role]] = relationship(secondary=UserRole.__table__)
    extra_permissions: Mapped[list[Permission]] = relationship(
        secondary=UserPermission.__table__
    )


class UserRead(BaseUserRead[uuid.UUID]):
    is_active: bool
    is_verified: bool


class UserCreate(BaseUserCreate):
    # A careless schema must not let users promote themselves
    is_verified: bool = False
    hashed_password: str | None = None


class UserUpdate(BaseUserUpdate):
    is_active: bool | None = None
    is_verified: bool | None = None
    password: str | None = None


class Identity(RelatedUUIDUserMixin, BaseIdentityMixin[uuid.UUID], Base):
    pass


class Session(RelatedUUIDUserMixin, BaseSessionMixin[uuid.UUID], Base):
    pass


class Token(RelatedUUIDUserMixin, BaseTokenMixin[uuid.UUID], Base):
    pass


class Users(SAUserRepository):
    model = User


class Identities(SAIdentityRepository):
    model = Identity


class Sessions(SASessionRepository):
    model = Session


class Tokens(SATokenRepository):
    model = Token


class Roles(SARoleRepository):
    model = Role
    user_model = User


class Permissions(SAPermissionRepository):
    model = Permission
    user_model = User
    role_model = Role


class FakeGoogle:
    name = "google"

    async def get_authorization_url(self, redirect_uri, state, scope):
        return f"https://idp/auth?redirect_uri={redirect_uri}&state={state}"

    async def get_access_token(self, code, redirect_uri):
        return {"access_token": "provider-token"}

    async def get_id_email(self, token):
        return "google-id", "oauth@example.com"


settings = FastAuthSettings(
    SECRET_KEY="test-secret-key-that-is-32-bytes-long", AUTOREGISTER_USER=True
)


@pytest_asyncio.fixture
async def sessionmaker(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/test.db")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest_asyncio.fixture
async def user(sessionmaker):
    async with sessionmaker() as db:
        user = User(
            email="user@example.com",
            hashed_password=default_hasher.hash("pass"),
            roles=[Role(name="editor", permissions=[Permission(code="post:edit")])],
            extra_permissions=[Permission(code="post:pin")],
        )
        db.add(user)
        await db.commit()
        return user


@pytest.fixture(params=["bearer", "cookie"])
def transport(request):
    return request.param


@pytest.fixture(params=["jwt", "database"])
def strategy(request):
    return request.param


@pytest.fixture
def app(sessionmaker, transport, strategy):
    async def get_db():
        async with sessionmaker() as db:
            try:
                yield db
                await db.commit()
            except Exception:
                await db.rollback()
                raise

    def get_auth_service(db=Depends(get_db)):  # sync on purpose
        return AuthService(
            settings,
            Users(db),
            providers=[OAuthProvider(FakeGoogle())],
            sessions=Sessions(db),
            identities=Identities(db),
            roles=Roles(db),
            permissions=Permissions(db),
            access_strategy=SAStrategy(Tokens(db)) if strategy == "database" else None,
        )

    security = FastAuth(
        settings,
        get_auth_service,
        BearerTransport() if transport == "bearer" else CookieTransport(settings),
    )

    app = FastAPI()
    app.state.sent = sent = {}
    app.state.security = security

    @security.hooks.on_verification_requested
    async def send_verification(user, token):
        sent["verification"] = token

    @security.hooks.on_password_reset_requested
    async def send_reset(user, token):
        sent["reset"] = token

    FastAuthError.register(app)
    app.include_router(get_auth_router(security))
    app.include_router(get_oauth_router(security))
    app.include_router(get_signup_router(security, UserCreate, UserRead))
    app.include_router(get_users_router(security, UserRead, UserUpdate))
    app.include_router(get_verification_router(security))
    app.include_router(get_reset_password_router(security))
    app.include_router(get_sessions_router(security))
    app.include_router(get_two_factor_router(security))

    @app.get("/ctx")
    async def ctx(ctx=security.authenticated()):
        return {
            "id": ctx.principal.id,
            "roles": sorted(ctx.roles),
            "permissions": sorted(ctx.permissions),
        }

    @app.get("/edit")
    async def edit(_=security.require_permission("post:edit")):
        return "ok"

    @app.get("/any")
    async def any_of(_=security.require_permission("no", "post:pin", any_of=True)):
        return "ok"

    @app.get("/all")
    async def all_of(_=security.require_permission("no", "post:pin")):
        return "ok"

    @app.get("/me")
    async def me(user: User = security.current_user()):
        return user.email

    @app.get("/admin")
    async def admin(_=security.require_role("admin")):
        return "ok"

    return app


class Client:
    """Hides where tokens are kept, like a real frontend would"""

    def __init__(self, http: AsyncClient, transport: str):
        self.http, self.transport, self.tokens = http, transport, {}

    async def login(self, email="user@example.com", password="pass"):
        return self.save(
            await self.http.post(
                "/auth/login", json={"login": email, "password": password}
            )
        )

    def save(self, response):
        if response.status_code == 200:
            if self.transport == "bearer":
                self.tokens = response.json()
            else:
                assert "access_token" not in response.json()
                self.tokens = dict(self.http.cookies)
        return response

    def _headers(self, token):
        if self.transport == "bearer":
            return {"Authorization": f"Bearer {token}"}
        return {}

    async def request(self, method, url, token=None, **kw):
        token = token or self.tokens.get("access_token")
        if self.transport == "cookie" and token:
            self.http.cookies.set("access_token", token, domain="test.local")
        return await self.http.request(method, url, headers=self._headers(token), **kw)

    async def get(self, url, token=None):
        return await self.request("GET", url, token)

    async def refresh(self, token=None):
        token = token or self.tokens["refresh_token"]
        if self.transport == "bearer":
            return self.save(
                await self.http.post("/auth/refresh", json={"refresh_token": token})
            )
        self.http.cookies.set("refresh_token", token, domain="test.local")
        return self.save(await self.http.post("/auth/refresh"))


@pytest_asyncio.fixture
async def client(app, transport):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://test.local"
    ) as http:
        yield Client(http, transport)


@pytest.mark.asyncio
async def test_login_protected_refresh_logout(client, user):
    assert (await client.get("/ctx")).status_code == 401
    assert (await client.login()).status_code == 200

    ctx = await client.get("/ctx")
    assert ctx.json() == {
        "id": str(user.id),
        "roles": ["editor"],
        "permissions": ["post:edit", "post:pin"],
    }
    assert (await client.get("/edit")).status_code == 200
    assert (await client.get("/any")).status_code == 200
    assert (await client.get("/all")).status_code == 403
    assert (await client.get("/admin")).status_code == 403
    assert (await client.get("/me")).json() == user.email

    old_access = client.tokens["access_token"]
    assert (await client.refresh()).status_code == 200
    assert client.tokens["access_token"] != old_access
    assert (await client.get("/ctx")).status_code == 200

    access = client.tokens["access_token"]
    assert (await client.request("POST", "/auth/logout")).status_code == 204
    assert (await client.get("/ctx", access)).status_code == 401


@pytest.mark.asyncio
async def test_wrong_password(client, user):
    assert (await client.login(password="wrong")).status_code == 401
    assert (await client.login(email="nobody@example.com")).status_code == 401


@pytest.mark.asyncio
async def test_access_and_refresh_are_not_interchangeable(client, user):
    await client.login()
    access, refresh = client.tokens["access_token"], client.tokens["refresh_token"]
    assert (await client.get("/ctx", refresh)).status_code == 401
    assert (await client.refresh(access)).status_code == 401


@pytest.mark.asyncio
async def test_inactive_user(client, user, sessionmaker):
    await client.login()
    async with sessionmaker() as db:
        (await db.get(User, user.id)).is_active = False
        await db.commit()
    assert (await client.get("/me")).status_code == 401
    assert (await client.refresh()).status_code == 401
    assert (await client.login()).status_code == 401


@pytest.mark.asyncio
async def test_garbage_token(client):
    assert (await client.get("/ctx", "garbage")).status_code == 401
    assert (await client.refresh("garbage")).status_code == 401


async def start_oauth(client):
    response = await client.http.get("/auth/oauth/google/redirect")
    assert response.status_code == 200
    return parse_qs(urlparse(response.json()["url"]).query)


@pytest.mark.asyncio
async def test_oauth_login(client):
    query = await start_oauth(client)
    assert query["redirect_uri"] == ["https://test.local/auth/oauth/google/callback"]

    callback = await client.http.get(
        "/auth/oauth/google/callback", params={"code": "c", "state": query["state"][0]}
    )
    assert client.save(callback).status_code == 200
    first = (await client.get("/ctx")).json()["id"]

    # The second login finds the same user
    query = await start_oauth(client)
    callback = await client.http.get(
        "/auth/oauth/google/callback", params={"code": "c", "state": query["state"][0]}
    )
    client.save(callback)
    assert (await client.get("/ctx")).json()["id"] == first


@pytest.mark.asyncio
async def test_oauth_state_is_bound_to_browser(client):
    state = (await start_oauth(client))["state"][0]
    client.http.cookies.clear()  # another browser opens the link
    callback = await client.http.get(
        "/auth/oauth/google/callback", params={"code": "c", "state": state}
    )
    assert callback.status_code == 401


@pytest.mark.asyncio
async def test_unknown_oauth_provider(client):
    for name in ("github", "password"):
        response = await client.http.get(f"/auth/oauth/{name}/redirect")
        assert response.status_code == 404


@pytest.mark.asyncio
async def test_logout_with_expired_access_token(client, user):
    """The refresh token is enough to close the session"""
    await client.login()
    access = client.tokens["access_token"]
    client.http.cookies.delete("access_token") if client.http.cookies else None
    client.tokens.pop("access_token")
    kw = {"json": client.tokens} if client.transport == "bearer" else {}
    response = await client.http.post("/auth/logout", **kw)
    assert response.status_code == 204
    assert (await client.get("/ctx", access)).status_code == 401


def test_openapi_has_security_scheme(app):
    assert app.openapi()["components"]["securitySchemes"]


@pytest.mark.asyncio
async def test_signup_and_verify(client, app, monkeypatch):
    monkeypatch.setattr(settings, "REQUIRE_VERIFIED_USER", True)
    body = {
        "email": "new@example.com",
        "password": "long enough",
        "is_verified": True,
        "hashed_password": "x",
    }
    response = await client.http.post("/auth/signup", json=body)
    assert response.status_code == 201
    assert response.json()["is_verified"] is False
    assert (await client.http.post("/auth/signup", json=body)).status_code == 400
    assert (await client.login("new@example.com", "long enough")).status_code == 401

    for email in ("new@example.com", "nobody@example.com"):
        response = await client.http.post(
            "/auth/request-verification", json={"email": email}
        )
        assert response.status_code == 202
    token = app.state.sent["verification"]
    assert (await client.get("/ctx", token)).status_code == 401
    response = await client.http.post("/auth/verify", json={"token": token})
    assert response.status_code == 204
    assert (await client.login("new@example.com", "long enough")).status_code == 200


@pytest.mark.asyncio
async def test_update_me(client, app, user):
    await client.login()
    await client.http.post("/auth/request-verification", json={"email": user.email})
    response = await client.request(
        "PATCH",
        "/users/me",
        json={
            "email": "new@example.com",
            "is_active": False,
            "is_verified": True,
            "password": "ignored",
        },
    )
    assert response.status_code == 200
    me = (await client.get("/users/me")).json()
    assert me == response.json()
    assert me["email"] == "new@example.com"
    assert me["is_active"] is True and me["is_verified"] is False

    # The token was sent to the old email
    response = await client.http.post(
        "/auth/verify", json={"token": app.state.sent["verification"]}
    )
    assert response.status_code == 401

    # Own email and null are ignored, the email of another user is an error
    await client.http.post(
        "/auth/signup", json={"email": "b@example.com", "password": "long enough"}
    )
    for email, status in (
        ("new@example.com", 200),
        (None, 200),
        ("b@example.com", 400),
    ):
        response = await client.request("PATCH", "/users/me", json={"email": email})
        assert response.status_code == status
    assert (await client.login("new@example.com")).status_code == 200


@pytest.mark.asyncio
async def test_password_reset(client, app, user):
    await client.login()
    for email in (user.email, "nobody@example.com"):
        response = await client.http.post(
            "/auth/forgot-password", json={"email": email}
        )
        assert response.status_code == 202

    body = {"token": app.state.sent["reset"], "new_password": "new password"}
    response = await client.http.post("/auth/reset-password", json=body)
    assert response.status_code == 204
    assert (await client.get("/ctx")).status_code == 401  # sessions are closed
    assert (await client.login()).status_code == 401
    assert (await client.login(password="new password")).status_code == 200

    # The token works only once
    response = await client.http.post("/auth/reset-password", json=body)
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_reused_refresh_token_closes_session(client, user):
    await client.login()
    stolen = client.tokens["refresh_token"]
    assert (await client.refresh()).status_code == 200
    latest = dict(client.tokens)

    assert (await client.refresh(stolen)).status_code == 401
    # The app rolls back on exceptions, the session must be closed anyway
    assert (await client.get("/ctx", latest["access_token"])).status_code == 401
    assert (await client.refresh(latest["refresh_token"])).status_code == 401
    assert (await client.login()).status_code == 200


@pytest.mark.asyncio
async def test_sessions(client, user, sessionmaker):
    await client.login()
    first = client.tokens["access_token"]
    await client.login()
    second = client.tokens["access_token"]

    sessions = (await client.get("/auth/sessions", second)).json()
    assert sorted(s["current"] for s in sessions) == [False, True]

    async with sessionmaker() as db:
        other = await Users(db).create({"email": "other@example.com"})
        foreign = await Sessions(db).create({"user_id": other.id, "is_active": True})
        await db.commit()
    url = f"/auth/sessions/{foreign.id}"
    assert (await client.request("DELETE", url, second)).status_code == 404

    [old] = [s["id"] for s in sessions if not s["current"]]
    response = await client.request("DELETE", f"/auth/sessions/{old}", second)
    assert response.status_code == 204
    assert (await client.get("/ctx", first)).status_code == 401
    assert (await client.get("/ctx", second)).status_code == 200

    response = await client.request("DELETE", "/auth/sessions", second)
    assert response.status_code == 204
    assert (await client.get("/ctx", second)).status_code == 401


@pytest.mark.asyncio
async def test_rate_limit_hooks(client, app, user):
    failed = []

    @app.state.security.hooks.before_login
    async def limit(provider, credentials):
        if failed.count(credentials.login) >= 2:
            raise TooManyRequests()

    @app.state.security.hooks.on_login_failed
    async def count(provider, credentials, error):
        failed.append(credentials.login)

    for status in (401, 401, 429):
        assert (await client.login(password="wrong")).status_code == status
    assert (await client.login()).status_code == 429


@pytest.fixture
def clock(monkeypatch):
    """Time steps of the authenticator app"""
    state = SimpleNamespace(counter=1000)
    monkeypatch.setattr(totp, "current_counter", lambda: state.counter)
    return state


async def enable_two_factor(client, clock):
    await client.login()
    setup = (await client.request("POST", "/auth/2fa/setup")).json()
    assert setup["secret"] in setup["uri"]
    body = {"code": totp.code_at(setup["secret"], clock.counter)}
    response = await client.request("POST", "/auth/2fa/enable", json=body)
    assert response.status_code == 204
    clock.counter += 1
    return setup["secret"]


@pytest.mark.asyncio
async def test_two_factor_login(client, user, clock):
    secret = await enable_two_factor(client, clock)

    response = await client.login()
    assert response.status_code == 401
    token = response.json()["two_factor_token"]
    assert (await client.get("/ctx", token)).status_code == 401

    body = {"token": token, "code": totp.code_at(secret, clock.counter)}
    response = await client.http.post("/auth/2fa/login", json=body)
    assert client.save(response).status_code == 200
    assert (await client.get("/ctx")).status_code == 200
    # The code works only once
    assert (await client.http.post("/auth/2fa/login", json=body)).status_code == 401

    clock.counter += 1
    body = {"code": totp.code_at(secret, clock.counter)}
    response = await client.request("POST", "/auth/2fa/disable", json=body)
    assert response.status_code == 204
    assert (await client.login()).status_code == 200


@pytest.mark.asyncio
async def test_two_factor_locks_after_failures(client, user, clock):
    secret = await enable_two_factor(client, clock)
    token = (await client.login()).json()["two_factor_token"]

    async def attempt(code):
        body = {"token": token, "code": code}
        return (await client.http.post("/auth/2fa/login", json=body)).status_code

    for _ in range(5):
        assert await attempt("wrong") == 401
    assert await attempt(totp.code_at(secret, clock.counter)) == 401
    clock.counter += 11
    assert await attempt(totp.code_at(secret, clock.counter)) == 200
