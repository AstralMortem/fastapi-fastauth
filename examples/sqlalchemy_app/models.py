import uuid

from fastauth.contrib.sqlalchemy.models import (
    BaseIdentityMixin,
    BasePermissionMixin,
    BaseRoleMixin,
    BaseRolePermissionRelMixin,
    BaseSessionMixin,
    BaseUserExtraPermissionMixin,
    BaseUserRoleRelMixin,
    BaseUUIDUserMixin,
    RBACUserMixin,
    RelatedUUIDUserMixin,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Model(DeclarativeBase):
    pass


# M2M permission with role
class PermRoleRel(BaseRolePermissionRelMixin, Model):
    pass


# M2M user with role
# RelatedUUIDUserMixin adds the user_id foreign key
class UserRoleRel(RelatedUUIDUserMixin, BaseUserRoleRelMixin[uuid.UUID], Model):
    pass


# M2M user with extra permissions
class UserPermRel(RelatedUUIDUserMixin, BaseUserExtraPermissionMixin[uuid.UUID], Model):
    pass


class Permission(BasePermissionMixin, Model):
    pass


class Role(BaseRoleMixin, Model):
    permissions: Mapped[list[Permission]] = relationship(
        secondary=PermRoleRel.__table__
    )


class User(RBACUserMixin, BaseUUIDUserMixin, Model):
    email: Mapped[str] = mapped_column(unique=True, index=True)
    hashed_password: Mapped[str]
    is_active: Mapped[bool] = mapped_column(default=True)
    is_verified: Mapped[bool] = mapped_column(default=False)
    roles: Mapped[list[Role]] = relationship(secondary=UserRoleRel.__table__)
    extra_permissions: Mapped[list[Permission]] = relationship(
        secondary=UserPermRel.__table__
    )


# External accounts, needed for OAuth
class Identity(RelatedUUIDUserMixin, BaseIdentityMixin[uuid.UUID], Model):
    pass


# Makes logout and "log out everywhere" work with JWT tokens
class Session(RelatedUUIDUserMixin, BaseSessionMixin[uuid.UUID], Model):
    pass
