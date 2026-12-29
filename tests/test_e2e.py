"""Real app, real routers, real database. Nothing is mocked except the OAuth provider."""

import uuid
from urllib.parse import parse_qs, urlparse

import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, relationship

from fastauth import FastAuth, FastAuthSettings
from fastauth.conf import CookieSettings, JWTSettings, OAuthProviderSettings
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
from fastauth.core.exceptions import FastAuthError
from fastauth.integration.routers.auth_router import get_auth_router
from fastauth.integration.routers.oauth import get_oauth_router
from fastauth.providers.oauth import create_oauth_provider
from fastauth.providers.password import PasswordProvider
from fastauth.services.auth import AuthService
from fastauth.services.authorization import AuthorizationService
from fastauth.services.identity import IdentityService
from fastauth.services.session import SessionService
from fastauth.services.token import TokenConfig, TokenService
from fastauth.strategies.jwt import JWTStrategy
from fastauth.transports.bearer import BearerTransport
from fastauth.transports.cookie import CookieTransport
from fastauth.utils.passwords import Argon2Hasher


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


class User(BaseUUIDUserMixin, Base):
    email: Mapped[str]
    hashed_password: Mapped[str | None]
    is_active: Mapped[bool]
    roles: Mapped[list[Role]] = relationship(secondary=UserRole.__table__)
    extra_permissions: Mapped[list[Permission]] = relationship(
        secondary=UserPermission.__table__
    )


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

    def __init__(self, client_id, client_secret):
        pass

    async def get_authorization_url(self, redirect_uri, state, scope):
        return f"https://idp/auth?redirect_uri={redirect_uri}&state={state}"

    async def get_access_token(self, code, redirect_uri):
        return {"access_token": "provider-token"}

    async def get_id_email(self, token):
        return "google-id", "oauth@example.com"


settings = FastAuthSettings(
    jwt=JWTSettings(JWT_SECRET_KEY="test-secret-key-that-is-32-bytes-long"),
    oauth={"google": OAuthProviderSettings(CLIENT_ID="id", CLIENT_SECRET="secret")},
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
            hashed_password=Argon2Hasher().hash("pass"),
            is_active=True,
            roles=[Role(name="editor", permissions=[Permission(code="post:edit")])],
            extra_permissions=[Permission(code="post:pin")],
        )
        db.add(user)
        await db.flush()
        await Identities(db).create(
            {
                "user_id": user.id,
                "provider": "password",
                "provider_user_id": str(user.id),
            }
        )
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
        tokens = (
            JWTStrategy(settings.jwt, uuid.UUID)
            if strategy == "jwt"
            else SAStrategy(Tokens(db))
        )
        users = Users(db)
        return AuthService(
            TokenService(TokenConfig(tokens, 60), TokenConfig(tokens, 600)),
            IdentityService(users, Identities(db), autoregister=True),
            SessionService(Sessions(db), 600),
            AuthorizationService(Roles(db), Permissions(db)),
            [PasswordProvider(users), create_oauth_provider(FakeGoogle, settings)],
        )

    if transport == "bearer":
        transports = BearerTransport()
    else:
        transports = (
            CookieTransport(CookieSettings(), "access_token", 60),
            CookieTransport(CookieSettings(), "refresh_token", 600),
        )
    security = FastAuth(settings, get_auth_service, transports=transports)

    async def create_user(data):
        async with sessionmaker() as db:
            user = await Users(db).create(
                {"email": data.meta_data["email"], "is_active": True}
            )
            await db.commit()
            return user

    app = FastAPI()
    FastAuthError.register(app)
    app.include_router(get_auth_router(security))
    app.include_router(get_oauth_router(security, create_user_callback=create_user))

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
    assert (await client.get("/admin")).status_code == 403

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
