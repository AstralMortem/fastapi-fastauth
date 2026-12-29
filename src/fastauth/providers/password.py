import asyncio
from typing import Generic, Protocol

from ..core.entities import PK, UserT
from ..core.exceptions import AuthenticationError
from ..core.identity import IdentityData
from ..ports.repositories import UserRepository
from ..utils.passwords import PasswordHasher, default_hasher


class PasswordCredentials(Protocol):
    login: str
    password: str


class PasswordProvider(Generic[UserT, PK]):
    provider_name = "password"

    def __init__(
        self,
        users: UserRepository[UserT, PK],
        hasher: PasswordHasher = default_hasher,
        *,
        login_field: str = "email",
        password_field: str = "hashed_password",
    ):
        self._users = users
        self._hasher = hasher
        self._login_field = login_field
        self._password_field = password_field

    async def authenticate(self, credentials: PasswordCredentials) -> IdentityData:
        user = await self._users.get_by_field(self._login_field, credentials.login)
        stored = getattr(user, self._password_field) if user is not None else None

        # Hashing is slow on purpose, keep it off the event loop
        is_valid, new_hash = await asyncio.to_thread(
            self._hasher.check, credentials.password, stored or self._hasher.dummy
        )
        if user is None or stored is None or not is_valid:
            raise AuthenticationError("Invalid credentials")

        if new_hash is not None:
            user = await self._users.update(user, {self._password_field: new_hash})

        return IdentityData(self.provider_name, str(user.id), user_id=user.id)
