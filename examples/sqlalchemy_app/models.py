from fastauth.contrib.sqlalchemy.models import (
    BaseUUIDUserMixin,
    RBACUserMixin,
    BasePermissionMixin,
    BaseRoleMixin,
    BaseRolePermissionRelMixin,
    BaseUserRoleRelMixin,
    RelatedUUIDUserMixin,
    BaseUserExtraPermissionMixin,
    BaseSessionMixin,
    BaseIdentityMixin,
)
from sqlalchemy.orm import Mapped, mapped_column, DeclarativeBase, relationship
import uuid


class Model(DeclarativeBase):
    pass


# M2M permission with role
class PermRoleRel(BaseRolePermissionRelMixin, Model):
    pass


# M2M user with role
# RelatedUUIDUserMixin just set foreign key for user_id field
class UserRoleRel(RelatedUUIDUserMixin, BaseUserRoleRelMixin[uuid.UUID], Model):
    pass


# M2M user with extra permissions
class UserPermRel(RelatedUUIDUserMixin, BaseUserExtraPermissionMixin[uuid.UUID], Model):
    pass


# Permission table
class Permission(BasePermissionMixin, Model):
    pass


# Role table
class Role(BaseRoleMixin, Model):
    permissions: Mapped[list[Permission]] = relationship(
        secondary=PermRoleRel.__table__
    )


# User model with UUID pk
class User(RBACUserMixin, BaseUUIDUserMixin, Model):
    email: Mapped[str] = mapped_column(unique=True, index=True)
    hashed_password: Mapped[str]  # For password provider
    roles: Mapped[list[Role]] = relationship(secondary=UserRoleRel.__table__)
    extra_permissions: Mapped[list[Permission]] = relationship(
        secondary=UserPermRel.__table__
    )


class Identity(RelatedUUIDUserMixin, BaseIdentityMixin[uuid.UUID], Model):
    pass


# Optional for session feature support
class Session(RelatedUUIDUserMixin, BaseSessionMixin[uuid.UUID], Model):
    pass
