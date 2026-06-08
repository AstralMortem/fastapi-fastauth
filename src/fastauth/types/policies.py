from abc import ABC, abstractmethod
# from .dto import AuthorizationContext


class PermissionMatcher(ABC):
    @abstractmethod
    def matches(self, granted: str, required: str) -> bool:
        raise NotImplementedError


# class Policy(ABC):
#     @abstractmethod
#     async def check(self, ctx: AuthorizationContext) -> bool:
#         raise NotImplementedError
