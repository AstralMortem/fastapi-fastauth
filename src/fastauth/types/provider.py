from abc import ABC, abstractmethod
from .dto import IdentityData
from typing import Any


class BaseAuthProvider(ABC):
    provider_name: str

    @abstractmethod
    async def authenticate(self, credentials: Any) -> IdentityData:
        """Check credentials and return IdentityData"""
        raise NotImplementedError

    async def challenge(self, context: Any | None = None) -> Any:
        """Optional, for example OAuth return authorization_url"""
        return None
