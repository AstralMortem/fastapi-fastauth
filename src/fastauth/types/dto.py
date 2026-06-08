from .generic import IdentityT, UserT, PK
from typing import Generic, Any
from dataclasses import dataclass, field
from datetime import datetime
import uuid


@dataclass(slots=True)
class Principal:
    id: str
    type: str = "user"


@dataclass(slots=True)
class AuthResult(Generic[UserT, IdentityT]):
    user: UserT
    idenity: IdentityT
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class IdentityData:
    provider: str
    provider_user_id: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class TokenPayload:
    # This is not JWT token fields, just internal convention
    # with same meaning as in JWT tokens

    sub: str
    jti: uuid.UUID = field(default_factory=uuid.uuid4)
    iat: datetime | None = None
    exp: datetime | None = None
    session_id: uuid.UUID | None = None
    scopes: list[str] = field(default_factory=list)
    claims: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class TokenPair:
    access_token: str
    refresh_token: str | None = None
    access_expires_at: datetime | None = None
    refresh_expires_at: datetime | None = None


@dataclass(slots=True)
class IssuedTokens:
    access_token: str
    access_payload: TokenPayload
    refresh_token: str | None = None
    refresh_payload: TokenPayload | None = None


# @dataclass(slots=True)
# class Resource:
#     id: str
#     type: str


# @dataclass(slots=True)
# class AuthorizationContext:
#     principal: Principal
#     permission: str
#     resource: Resource | None = None
#     metadata: dict | None = None


@dataclass(slots=True)
class SecurityContext(Generic[PK]):
    user_id: PK
    principal: Principal
    session_id: uuid.UUID | None
    permissions: set[str]
    roles: list[str]
