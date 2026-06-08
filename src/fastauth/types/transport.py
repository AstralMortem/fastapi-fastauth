from abc import ABC, abstractmethod
from typing import Any
from fastapi import Request, Response


class BaseTokenTransport(ABC):
    @classmethod
    def openapi_schema(cls) -> dict[str, Any]:
        """Return security schema for openapi integration"""
        return {}

    @abstractmethod
    async def extract(self, request: Request) -> str | None:
        """Extract token from request"""
        raise NotImplementedError

    @abstractmethod
    async def attach(self, response: Response, token: str) -> Response:
        """Set token in response"""
        raise NotImplementedError

    async def clear(self, response: Response) -> Response:
        """Clear response from token"""
        raise NotImplementedError
