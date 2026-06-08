from typing import Protocol
from argon2 import PasswordHasher as _Argon2


class BasePassworHasher(Protocol):
    def hash(self, password: str) -> str: ...
    def verify(self, plain: str, hash: str) -> bool: ...
    def check(self, plain: str, hash: str) -> tuple[bool, str | None]: ...


class Argon2Hasher:
    def __init__(self, **params):
        self._hasher = _Argon2(**params)

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, plain: str, hash: str) -> bool:
        try:
            return self._hasher.verify(hash, plain)
        except Exception:
            return False

    def check(self, plain: str, hash: str) -> tuple[bool, str | None]:
        is_valid = self.verify(plain, hash)
        rehashed = None
        if self._hasher.check_needs_rehash(hash):
            rehashed = self.hash(plain)
        return is_valid, rehashed
