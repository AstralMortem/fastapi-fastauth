from datetime import datetime
from typing import TYPE_CHECKING, Any, Generic
import uuid
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Integer,
    PrimaryKeyConstraint,
    func,
    UniqueConstraint,
    JSON,
)
from fastauth.core.entities import PK, PermissionT, RoleT


class BaseUserMixin(Generic[PK]):
    __tablename__ = "users"
    __abstract__ = True

    if TYPE_CHECKING:
        id: PK


class BaseUUIDUserMixin(BaseUserMixin[uuid.UUID]):
    __abstract__ = True
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)  # type: ignore


class BaseIntUserMixin(BaseUserMixin[int]):
    __abstract__ = True
    id: Mapped[int] = mapped_column(
        # SQLite only autoincrements INTEGER primary keys
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )  # type: ignore


class TwoFactorUserMixin:
    totp_secret: Mapped[str | None]
    totp_enabled: Mapped[bool] = mapped_column(default=False)
    totp_last_counter: Mapped[int] = mapped_column(default=0)
    totp_failures: Mapped[int] = mapped_column(default=0)


class RelatedUUIDUserMixin:
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )


class RelatedIntUserMixin:
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))


class RBACUserMixin(Generic[PK, RoleT, PermissionT]):
    if TYPE_CHECKING:
        roles: list[RoleT]
        extra_permissions: list[PermissionT]


class BaseSessionMixin(Generic[PK]):
    __tablename__ = "auth_sessions"

    if TYPE_CHECKING:
        id: uuid.UUID
        user_id: PK
        expires_at: datetime | None
        created_at: datetime
        is_active: bool
        refresh_jti: uuid.UUID | None
    else:
        id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)  # type: ignore
        refresh_jti: Mapped[uuid.UUID | None]
        expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), server_default=func.now()
        )
        is_active: Mapped[bool] = mapped_column(default=True)


class BaseRoleMixin:
    __tablename__ = "auth_roles"

    if TYPE_CHECKING:
        id: uuid.UUID
        name: str
        permissions: list["BasePermissionMixin"]
    else:
        id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)  # type: ignore
        name: Mapped[str] = mapped_column(unique=True, index=True)


class BasePermissionMixin:
    __tablename__ = "auth_permissions"

    if TYPE_CHECKING:
        code: str
    else:
        code: Mapped[str] = mapped_column(primary_key=True)


class BaseRolePermissionRelMixin:
    __tablename__ = "auth_role_permission_rel"
    role_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("auth_roles.id", ondelete="CASCADE"), primary_key=True
    )
    permission_id: Mapped[str] = mapped_column(
        ForeignKey("auth_permissions.code", ondelete="CASCADE"), primary_key=True
    )


class BaseUserRoleRelMixin(Generic[PK]):
    __tablename__ = "auth_user_role_rel"
    __table_args__ = (
        PrimaryKeyConstraint("role_id", "user_id", name="pk_user_role_rel"),
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("auth_roles.id", ondelete="CASCADE")
    )
    if TYPE_CHECKING:
        user_id: PK


class BaseUserExtraPermissionMixin(Generic[PK]):
    __tablename__ = "auth_user_extra_permission_rel"
    __table_args__ = (
        PrimaryKeyConstraint("permission_id", "user_id", name="pk_user_extra_perm_rel"),
    )
    permission_id: Mapped[str] = mapped_column(
        ForeignKey("auth_permissions.code", ondelete="CASCADE")
    )
    if TYPE_CHECKING:
        user_id: PK


class BaseIdentityMixin(Generic[PK]):
    __tablename__ = "auth_identities"
    __table_args__ = (
        UniqueConstraint("provider", "provider_user_id", name="uq_identity"),
    )

    if TYPE_CHECKING:
        id: uuid.UUID
        user_id: PK
        provider: str
        provider_user_id: str
        meta_data: dict[str, Any]
        created_at: datetime
    else:
        id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
        provider: Mapped[str]
        provider_user_id: Mapped[str]
        meta_data: Mapped[dict] = mapped_column(JSON, default=dict)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), server_default=func.now()
        )


class BaseTokenMixin(Generic[PK]):
    __tablename__ = "auth_tokens"
    if TYPE_CHECKING:
        id: uuid.UUID
        token_hash: str
        user_id: PK
        session_id: uuid.UUID | None
        type: str
        data: dict[str, Any]
        expires_at: datetime | None
        is_active: bool
    else:
        id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
        token_hash: Mapped[str] = mapped_column(unique=True, index=True)
        session_id: Mapped[uuid.UUID | None]
        type: Mapped[str]
        data: Mapped[dict] = mapped_column(JSON, default=dict)
        expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
        is_active: Mapped[bool] = mapped_column(default=True)
