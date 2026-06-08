import uuid
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Any, Generic, TypeVar

from sqlalchemy.orm import selectinload
from fastauth.types.generic import (
    IdentityT,
    SessionT,
    UserT,
    PK,
    RoleT,
    PermissionT,
)
from sqlalchemy import func, select, union_all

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
    async def get_by_field(self, field: str, value: Any) -> UserT | None:
        q = select(self.model).filter_by(**{field: value})
        return await self.session.scalar(q)


class SASessionRepository(
    _RetrieveMixin[SessionT, uuid.UUID], _CreateMixin[SessionT], Generic[SessionT]
):
    async def revoke(self, session_id: uuid.UUID) -> None:
        session = await self.session.get(self.model, session_id)
        if session is not None:
            session.is_active = False
            await self.session.flush()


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
        return list((await self.session.scalars(qs)).all())

    async def count_for_user(self, user_id: PK) -> int:
        qs = select(func.count()).select_from(self.model).filter_by(user_id=user_id)
        return int(await self.session.scalar(qs) or 0)


class SARoleRepository(_SQLAlchemyRepo[RoleT], Generic[UserT, PK, RoleT]):
    user_model: type[UserT]

    async def roles_for(self, user_id: PK) -> list[RoleT]:
        q = (
            select(self.model)
            .join(self.user_model.roles)  # type: ignore
            .where(self.user_model.id == user_id)  # type: ignore
        )
        return list((await self.session.scalars(q)).unique().all())


class SAPermissionRepository(
    _SQLAlchemyRepo[PermissionT], Generic[UserT, PK, RoleT, PermissionT]
):
    user_model: type[UserT]
    role_model: type[RoleT]

    async def permissions_for(self, user_id: PK) -> set[str]:
        stmt = select(self.user_model).where(self.user_model.id == user_id).options(
            selectinload(self.user_model.roles).selectinload(self.role_model.permissions),
            selectinload(self.user_model.extra_permissions)
        )
        user = await self.session.scalar(stmt)
        return {p.code for p in user.extra_permissions} | {p.code for role in user.roles for p in role.permissions}

