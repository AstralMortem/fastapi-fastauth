from functools import cached_property

from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher


class PasswordHasher:
    """Hashes with Argon2. Bcrypt hashes are accepted and upgraded on login."""

    def __init__(self, password_hash: PasswordHash | None = None):
        self._hash = password_hash or PasswordHash((Argon2Hasher(), BcryptHasher()))

    def hash(self, password: str) -> str:
        return self._hash.hash(password)

    def check(self, plain: str, hashed: str) -> tuple[bool, str | None]:
        """Return (is valid, new hash if the stored one is outdated)"""
        try:
            return self._hash.verify_and_update(plain, hashed)
        except UnknownHashError:
            return False, None

    @cached_property
    def dummy(self) -> str:
        """Checked when the user does not exist, so response time does not reveal it"""
        return self.hash("__dummy__")


# Shared, because services are created on every request and dummy is slow to compute
default_hasher = PasswordHasher()
