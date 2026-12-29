import uuid
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Any, Generic, TypeVar

from sqlalchemy.orm import selectinload
from fastauth.core.entities import (
    IdentityT,
    SessionT,
    UserT,
    PK,
    RoleT,
    PermissionT,
)
from sqlalchemy import func, select, update
from .models import BaseTokenMixin

T = TypeVar("T")


class _SQLAlchemyRepo(Generic[T]):
    model: type[T]

    def __init__(self, session: AsyncSession):
        self.session = session


class _CreateMixin(_SQLAlchemyRepo[T], Generic[T]):
    async def create(self, payload: dict[str, Any]) -> T:
        instance = self.model(**payload)
        self.session.add(instance)
        await self.session.flush()
        await self.session.refresh(instance)
        return instance


class _UpdateMixin(_SQLAlchemyRepo[T], Generic[T]):
    async def update(self, item: T, payload: dict[str, Any]) -> T:
        for k, v in payload.items():
            setattr(item, k, v)
        await self.session.flush()
        await self.session.refresh(item)
        return item


class _RetrieveMixin(_SQLAlchemyRepo[T], Generic[T, PK]):
    async def get(self, item_id: PK) -> T | None:
        return await self.session.get(self.model, item_id)

    async def get_by_field(self, field: str, value: Any) -> UserT | None:
        q = select(self.model).filter_by(**{field: value})
        return await self.session.scalar(q)


class _DeleteMixin(_SQLAlchemyRepo[T], Generic[T]):
    async def delete(self, item: T) -> None:
        await self.session.delete(item)
        await self.session.flush()


class SAUserRepository(
    _CreateMixin[UserT],
    _UpdateMixin[UserT],
    _RetrieveMixin[UserT, PK],
    Generic[UserT, PK],
):
    pass


class SASessionRepository(
    _RetrieveMixin[SessionT, uuid.UUID], _CreateMixin[SessionT], Generic[SessionT, PK]
):
    async def revoke(self, session_id: uuid.UUID) -> None:
        session = await self.session.get(self.model, session_id)
        if session is not None:
            session.is_active = False
            await self.session.flush()

    async def rotate(
        self, session_id: uuid.UUID, old_jti: uuid.UUID, new_jti: uuid.UUID
    ) -> bool:
        result = await self.session.execute(
            update(self.model)
            .where(self.model.id == session_id, self.model.refresh_jti == old_jti)
            .values(refresh_jti=new_jti)
        )
        return result.rowcount == 1

    async def list_for_user(self, user_id: PK) -> list[SessionT]:
        qs = select(self.model).filter_by(user_id=user_id, is_active=True)
        return (await self.session.scalars(qs)).all()


class SAIdentityRepository(
    _RetrieveMixin[IdentityT, uuid.UUID],
    _CreateMixin[IdentityT],
    _UpdateMixin[IdentityT],
    _DeleteMixin[IdentityT],
    Generic[IdentityT, PK],
):
    async def get_by_provider(
        self, provider: str, provider_user_id: str
    ) -> IdentityT | None:
        q = select(self.model).filter_by(
            provider=provider, provider_user_id=provider_user_id
        )
        return await self.session.scalar(q)

    async def list_for_user(self, user_id: PK) -> list[IdentityT]:
        qs = select(self.model).filter_by(user_id=user_id)
        return (await self.session.scalars(qs)).all()

    async def count_for_user(self, user_id: PK) -> int:
        qs = select(func.count()).select_from(self.model).filter_by(user_id=user_id)
        return int(await self.session.scalar(qs) or 0)


class SARoleRepository(_SQLAlchemyRepo[RoleT], Generic[UserT, PK, RoleT]):
    user_model: type[UserT]

    def __init_subclass__(cls, **kw):
        super().__init_subclass__(**kw)
        if not hasattr(cls, "user_model"):
            raise TypeError(f"{cls.__name__} must define 'user_model' field")

    async def roles_for(self, user_id: PK) -> frozenset[str]:
        q = (
            select(self.model.name)
            .join(self.user_model.roles)  # type: ignore
            .where(self.user_model.id == user_id)  # type: ignore
        )
        return frozenset((await self.session.scalars(q)).unique().all())


class SAPermissionRepository(
    _SQLAlchemyRepo[PermissionT], Generic[UserT, PK, RoleT, PermissionT]
):
    user_model: type[UserT]
    role_model: type[RoleT]

    def __init_subclass__(cls, **kw):
        super().__init_subclass__(**kw)
        for f in ["user_model", "role_model"]:
            if not hasattr(cls, f):
                raise TypeError(f"{cls.__name__} must define '{f}' field")

    async def permissions_for(self, user_id: PK) -> frozenset[str]:
        has_extra = hasattr(self.user_model, "extra_permissions")
        load = [
            selectinload(self.user_model.roles).selectinload(
                self.role_model.permissions
            )
        ]
        if has_extra:
            load.append(selectinload(self.user_model.extra_permissions))
        stmt = (
            select(self.user_model).where(self.user_model.id == user_id).options(*load)
        )
        user = await self.session.scalar(stmt)
        if user is None:
            return frozenset()
        permissions = {p.code for role in user.roles for p in role.permissions}
        if has_extra:
            permissions |= {p.code for p in user.extra_permissions}
        return frozenset(permissions)


class SATokenRepository(
    _CreateMixin[BaseTokenMixin],
    _RetrieveMixin[BaseTokenMixin, uuid.UUID],
):
    async def get_by_token_hash(self, token_hash: str) -> BaseTokenMixin | None:
        return await self.get_by_field("token_hash", token_hash)

    async def revoke(self, token_hash: str) -> None:
        token = await self.get_by_token_hash(token_hash)
        if token is not None:
            token.is_active = False
            await self.session.flush()
