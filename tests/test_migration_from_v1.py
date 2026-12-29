"""A database created by fastauth v1.1.3 works with the models from docs/guide/migration.md"""

import sqlite3
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import ForeignKey
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from fastauth import AuthService, FastAuthSettings
from fastauth.contrib.sqlalchemy.models import (
    BaseIdentityMixin,
    BaseSessionMixin,
    BaseUUIDUserMixin,
    RelatedUUIDUserMixin,
)
from fastauth.contrib.sqlalchemy.repositories import (
    SAIdentityRepository,
    SAPermissionRepository,
    SARoleRepository,
    SASessionRepository,
    SAUserRepository,
)
from fastauth.contrib.sqlalchemy.types import GUID
from fastauth.core.identity import IdentityData

USER_ID = "0a5fa3c4-5d5b-4b0e-9c55-6f6c1a2b3c4d"

# Dumped from a database created by v1.1.3
V1_DATABASE = f"""
CREATE TABLE users (
    id CHAR(36) NOT NULL PRIMARY KEY, email VARCHAR(255) NOT NULL,
    hashed_password VARCHAR(255) NOT NULL, is_active BOOLEAN NOT NULL,
    is_verified BOOLEAN NOT NULL
);
INSERT INTO users VALUES('{USER_ID}', 'old@example.com',
    '$argon2id$v=19$m=65536,t=3,p=4$3DG0iURfgZXGr77cbqlwqw$5HaVgH8/sQaelmd+NB9N6ZAIJ6s5kpe2IkWK5OE+hKg', 1, 1);
CREATE TABLE oauth_accounts (
    user_id CHAR(36) NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    id CHAR(36) NOT NULL PRIMARY KEY, oauth_name VARCHAR(255) NOT NULL,
    account_id VARCHAR(255) NOT NULL, account_email VARCHAR(255) NOT NULL,
    access_token VARCHAR NOT NULL, refresh_token VARCHAR, expires_at INTEGER
);
INSERT INTO oauth_accounts VALUES('{USER_ID}', '11111111-2222-4333-8444-555555555555',
    'google', 'google-id', 'old@example.com', 't', NULL, NULL);
CREATE TABLE permissions (
    id INTEGER NOT NULL PRIMARY KEY, name VARCHAR, description VARCHAR,
    action VARCHAR(255) NOT NULL, resource VARCHAR(255) NOT NULL,
    CONSTRAINT uq_resource_action UNIQUE (resource, action)
);
INSERT INTO permissions VALUES(1, NULL, NULL, 'edit', 'post');
CREATE TABLE roles (id INTEGER NOT NULL PRIMARY KEY, name VARCHAR(255) NOT NULL);
INSERT INTO roles VALUES(1, 'editor');
CREATE TABLE role_permission_rel (
    role_id INTEGER NOT NULL REFERENCES roles (id),
    permission_id INTEGER NOT NULL REFERENCES permissions (id),
    PRIMARY KEY (role_id, permission_id)
);
INSERT INTO role_permission_rel VALUES(1, 1);
CREATE TABLE user_role_rel (
    user_id CHAR(36) NOT NULL REFERENCES users (id),
    role_id INTEGER NOT NULL REFERENCES roles (id), PRIMARY KEY (user_id, role_id)
);
INSERT INTO user_role_rel VALUES('{USER_ID}', 1);
"""

COPY_IDENTITIES = """
INSERT INTO auth_identities
    (id, user_id, provider, provider_user_id, meta_data, created_at)
SELECT REPLACE(id, '-', ''), user_id, oauth_name, account_id, '{}', CURRENT_TIMESTAMP
FROM oauth_accounts
"""


class Base(DeclarativeBase):
    pass


class RolePermission(Base):
    __tablename__ = "role_permission_rel"
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), primary_key=True)
    permission_id: Mapped[int] = mapped_column(
        ForeignKey("permissions.id"), primary_key=True
    )


class UserRole(Base):
    __tablename__ = "user_role_rel"
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), primary_key=True)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), primary_key=True)


class Permission(Base):
    __tablename__ = "permissions"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None]
    description: Mapped[str | None]
    resource: Mapped[str]
    action: Mapped[str]

    @property
    def code(self) -> str:
        return f"{self.resource}:{self.action}"


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True, index=True)
    permissions: Mapped[list[Permission]] = relationship(
        secondary=RolePermission.__table__
    )


class User(BaseUUIDUserMixin, Base):
    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(unique=True, index=True)
    hashed_password: Mapped[str]
    is_active: Mapped[bool] = mapped_column(default=True)
    is_verified: Mapped[bool] = mapped_column(default=False)
    roles: Mapped[list[Role]] = relationship(secondary=UserRole.__table__)


class Identity(RelatedUUIDUserMixin, BaseIdentityMixin[uuid.UUID], Base):
    pass


class Session(RelatedUUIDUserMixin, BaseSessionMixin[uuid.UUID], Base):
    pass


class Users(SAUserRepository):
    model = User


class Identities(SAIdentityRepository):
    model = Identity


class Sessions(SASessionRepository):
    model = Session


class Roles(SARoleRepository):
    model = Role
    user_model = User


class Permissions(SAPermissionRepository):
    model = Permission
    user_model = User
    role_model = Role


class FakeProvider:
    provider_name = "google"

    async def authenticate(self, credentials):
        return IdentityData("google", "google-id", {"email": "old@example.com"})


@pytest.mark.asyncio
async def test_v1_database(tmp_path):
    path = tmp_path / "v1.db"
    with sqlite3.connect(path) as db:
        db.executescript(V1_DATABASE)

    engine = create_async_engine(f"sqlite+aiosqlite:///{path}")
    async with engine.begin() as conn:
        # Only creates the new tables: auth_identities and auth_sessions
        await conn.run_sync(Base.metadata.create_all)
        await conn.exec_driver_sql(COPY_IDENTITIES)

    async with async_sessionmaker(engine)() as db:
        auth = AuthService(
            FastAuthSettings(SECRET_KEY="x" * 32),
            Users(db),
            providers=[FakeProvider()],
            sessions=Sessions(db),
            identities=Identities(db),
            roles=Roles(db),
            permissions=Permissions(db),
        )
        credentials = SimpleNamespace(login="old@example.com", password="old password")
        tokens = await auth.login(credentials)
        ctx = await auth.get_security_context(tokens.access_token)
        assert str(ctx.principal.id) == USER_ID
        assert ctx.roles == {"editor"}
        assert ctx.permissions == {"post:edit"}

        tokens = await auth.login(None, "google")
        assert str(tokens.access_payload.sub) == USER_ID
    await engine.dispose()
