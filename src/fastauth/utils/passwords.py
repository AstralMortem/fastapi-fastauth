from typing import Protocol
from argon2 import PasswordHasher as _Argon2


class BasePassworHasher(Protocol):
    def hash(self, password: str) -> str: ...
    def verify(self, plain: str, hash: str) -> bool: ...
    def check(self, plain: str, hash: str) -> tuple[bool, str | None]: ...
    def dummy(sefl) -> str:
        """
        Return a pre-computed hash of an arbitrary string.
        Used to run check() even when user is not found
        so response time is identical regardless of user existence.
        """


class Argon2Hasher:
    _DUMMY_HASH: str | None = None

    def __init__(self, **params):
        self._hasher = _Argon2(**params)
        if Argon2Hasher._DUMMY_HASH is None:
            Argon2Hasher._DUMMY_HASH = self._hasher.hash("__dummy__")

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

    def dummy(self):
        return self._DUMMY_HASH
