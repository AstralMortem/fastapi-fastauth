from typing import Protocol, Any
from ..core.identity import IdentityData


class AuthProvider(Protocol):
    provider_name: str

    async def authenticate(self, credentials: Any) -> IdentityData: ...
