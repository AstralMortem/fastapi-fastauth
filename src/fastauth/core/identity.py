from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class IdentityData:
    """Who a provider says the user is.

    Set user_id if the provider already knows your user (password, magic link).
    Otherwise the user is looked up by provider and provider_user_id (OAuth).
    """

    provider: str
    provider_user_id: str
    meta_data: dict[str, Any] = field(default_factory=dict)
    user_id: Any = None
