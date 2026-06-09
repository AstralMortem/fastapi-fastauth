import pytest
import uuid
from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    create_async_engine,
    AsyncSession,
    async_sessionmaker,
)
from sqlalchemy.orm import DeclarativeBase, relationship, Mapped, mapped_column
from sqlalchemy import Integer, String, ForeignKey, Table, Column
import pytest_asyncio

from fastauth.contrib.sqlalchemy.models import (
    BaseIdentityMixin,
    BaseIntUserMixin,
    BasePermissionMixin,
    BaseRoleMixin,
    BaseRolePermissionRelMixin,
    BaseSessionMixin,
    BaseUserExtraPermissionMixin,
    BaseUserRoleRelMixin,
    RBACUserMixin,
    RelatedIntUserMixin,
)


class Base(DeclarativeBase):
    pass


class Permission(BasePermissionMixin, Base):
    pass


class Role(BaseRoleMixin, Base):
    permissions: Mapped[list[Permission]] = relationship(
        secondary="auth_role_permission_rel"
    )


class User(RBACUserMixin[int, Role, Permission], BaseIntUserMixin, Base):
    email: Mapped[str] = mapped_column(String)
    roles: Mapped[list[Role]] = relationship(
        secondary="auth_user_role_rel", lazy="selectin"
    )
    extra_permissions: Mapped[list[Permission]] = relationship(
        secondary="auth_user_extra_permission_rel", lazy="selectin"
    )


class SessionModel(RelatedIntUserMixin, BaseSessionMixin[int], Base):
    pass


class IdentityModel(RelatedIntUserMixin, BaseIdentityMixin[int], Base):
    pass


class UserRoleRel(Base, RelatedIntUserMixin, BaseUserRoleRelMixin[int]):
    pass


class RolePermissionRel(BaseRolePermissionRelMixin, Base):
    pass


class UserPermissionRel(RelatedIntUserMixin, BaseUserExtraPermissionMixin[int], Base):
    pass


# =========================================================
# 2. IMPORT YOUR REPOSITORIES HERE
# =========================================================

from fastauth.contrib.sqlalchemy.repositories import (
    SAUserRepository,
    SASessionRepository,
    SAIdentityRepository,
    SARoleRepository,
    SAPermissionRepository,
)


# =========================================================
# 3. DATABASE FIXTURE
# =========================================================


@pytest_asyncio.fixture
async def session() -> AsyncGenerator[AsyncSession, None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async_session = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )

    async with async_session() as session:
        yield session


# =========================================================
# 4. USER REPOSITORY TESTS
# =========================================================


@pytest.mark.asyncio
async def test_user_create_and_get(session):
    repo = SAUserRepository(session)
    repo.model = User

    user = await repo.create({"email": "test@mail.com"})
    fetched = await repo.get(user.id)

    assert fetched.email == "test@mail.com"


# =========================================================
# 5. IDENTITY REPOSITORY TESTS
# =========================================================


@pytest.mark.asyncio
async def test_identity_provider_lookup(session):
    repo = SAIdentityRepository(session)
    repo.model = IdentityModel

    identity = await repo.create(
        {
            "user_id": 1,
            "provider": "google",
            "provider_user_id": "abc",
        }
    )

    found = await repo.get_by_provider("google", "abc")

    assert found.id == identity.id


@pytest.mark.asyncio
async def test_identity_count_and_list(session):
    repo = SAIdentityRepository(session)
    repo.model = IdentityModel

    await repo.create(
        {
            "user_id": 1,
            "provider": "google",
            "provider_user_id": "a",
        }
    )

    await repo.create(
        {
            "user_id": 1,
            "provider": "github",
            "provider_user_id": "b",
        }
    )

    count = await repo.count_for_user(1)
    lst = await repo.list_for_user(1)

    assert count == 2
    assert len(lst) == 2


# =========================================================
# 6. SESSION REPOSITORY TESTS
# =========================================================


@pytest.mark.asyncio
async def test_session_revoke(session):
    repo = SASessionRepository(session)
    repo.model = SessionModel

    s = await repo.create(
        {
            "id": uuid.uuid4(),
            "user_id": 1,
            "is_active": 1,
        }
    )

    await repo.revoke(s.id)

    db = await session.get(SessionModel, s.id)
    assert db.is_active == 0 or db.is_active is False


# =========================================================
# 7. ROLE REPOSITORY TESTS
# =========================================================


@pytest.mark.asyncio
async def test_roles_for_user(session):
    repo = SARoleRepository(session)
    repo.model = Role
    repo.user_model = User

    user = User(id=1, email="a")
    role = Role(name="admin")

    user.roles.append(role)

    session.add(user)
    await session.commit()

    roles = await repo.roles_for(1)

    assert len(roles) == 1
    assert roles[0].name == "admin"


# =========================================================
# 8. PERMISSION REPOSITORY TESTS (CRITICAL)
# =========================================================


@pytest.mark.asyncio
async def test_permissions_direct_user(session):
    repo = SAPermissionRepository(session)
    repo.model = Permission
    repo.user_model = User
    repo.role_model = Role

    user = User(id=1, email="a")
    perm = Permission(code="read")

    user.extra_permissions.append(perm)

    session.add(user)
    await session.commit()

    perms = await repo.permissions_for(1)

    assert "read" in perms


@pytest.mark.asyncio
async def test_permissions_from_role(session):
    repo = SAPermissionRepository(session)
    repo.model = Permission
    repo.user_model = User
    repo.role_model = Role

    user = User(id=1, email="a")
    role = Role(name="admin")
    perm = Permission(code="write")

    role.permissions.append(perm)
    user.roles.append(role)

    session.add(user)
    await session.commit()

    perms = await repo.permissions_for(1)

    assert "write" in perms


@pytest.mark.asyncio
async def test_permissions_deduplication(session):
    repo = SAPermissionRepository(session)
    repo.model = Permission
    repo.user_model = User
    repo.role_model = Role

    user = User(id=1, email="a")
    role = Role(name="admin")
    perm = Permission(code="read")

    user.extra_permissions.append(perm)
    role.permissions.append(perm)
    user.roles.append(role)

    session.add(user)
    await session.commit()

    perms = await repo.permissions_for(1)

    assert perms == {"read"}
