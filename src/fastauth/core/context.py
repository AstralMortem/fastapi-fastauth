from dataclasses import dataclass
from typing import Generic
import uuid
from .entities import PK


@dataclass(slots=True)
class Principal(Generic[PK]):
    id: PK
    type: str = "user"


@dataclass(slots=True)
class SecurityContext(Generic[PK]):
    principal: Principal[PK]
    session_id: uuid.UUID | None
    permissions: frozenset[str]
    roles: frozenset[str]
