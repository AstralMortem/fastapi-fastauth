from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class IdentityData:
    provider: str
    provider_user_id: str
    meta_data: dict[str, Any] = field(default_factory=dict)
