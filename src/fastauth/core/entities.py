from datetime import datetime
from typing import Any, TypeVar, Protocol
import uuid


PK = TypeVar("PK")
UserT = TypeVar("UserT", bound="UserProtocol | RBACUserProtocol")
SessionT = TypeVar("SessionT", bound="SessionProtocol")
RoleT = TypeVar("RoleT", bound="RoleProtocol")
PermissionT = TypeVar("PermissionT", bound="PermissionProtocol")
IdentityT = TypeVar("IdentityT", bound="IdentityProtocol")


class UserProtocol(Protocol[PK]):
    id: PK


class RBACUserProtocol(UserProtocol[PK], Protocol[PK, RoleT, PermissionT]):
    roles: list[RoleT]
    extra_permissions: list[PermissionT]


class SessionProtocol(Protocol[PK]):
    id: uuid.UUID
    user_id: PK
    created_at: datetime
    expires_at: datetime | None
    is_active: bool
    refresh_jti: uuid.UUID | None  # the only refresh token that is still valid


class RoleProtocol(Protocol[PermissionT]):
    id: uuid.UUID
    name: str
    permissions: list[PermissionT]


class PermissionProtocol(Protocol):
    code: str


class IdentityProtocol(Protocol[PK]):
    id: uuid.UUID
    user_id: PK
    provider: str
    provider_user_id: str
    meta_data: dict[str, Any]
    created_at: datetime
