from typing import Protocol


class PermissionMatcher(Protocol):
    def matches(self, granted: str, required: str) -> bool: ...
