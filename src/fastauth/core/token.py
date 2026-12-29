from dataclasses import dataclass, field
from typing import Any, Generic
import uuid
from datetime import datetime
from .entities import PK


@dataclass(slots=True)
class TokenPayload(Generic[PK]):
    sub: PK
    type: str = "access"
    jti: uuid.UUID = field(default_factory=uuid.uuid4)
    iat: datetime | None = None
    exp: datetime | None = None
    session_id: uuid.UUID | None = None
    scopes: list[str] = field(default_factory=list)
    claims: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class IssuedTokens:
    access_token: str
    access_payload: TokenPayload
    refresh_token: str | None = None
    refresh_payload: TokenPayload | None = None
