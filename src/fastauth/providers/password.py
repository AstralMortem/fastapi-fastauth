from typing import Generic, Protocol
from ..core.entities import UserT, PK
from ..utils.passwords import Argon2Hasher, BasePassworHasher
from ..ports.repositories import UserRepository
from ..core.identity import IdentityData
from ..core.exceptions import AuthenticationError, BadRequest, UserNotFound


class PasswordCredentials(Protocol):
    login: str
    password: str


class PasswordProvider(Generic[UserT, PK]):
    provider_name = "password"

    def __init__(
        self,
        user_repo: UserRepository[UserT, PK],
        hasher: BasePassworHasher = Argon2Hasher(),
        *,
        login_field: str = "email",
        password_field: str = "hashed_password",
    ):
        self._user_repo = user_repo
        self._hasher = hasher
        self._login_field = login_field
        self._password_field = password_field

    async def authenticate(self, credentials: PasswordCredentials) -> IdentityData:
        user = await self._user_repo.get_by_field(self._login_field, credentials.login)

        dummy_hash = self._hasher.dummy()
        stored_hash = (
            getattr(user, self._password_field, None)
            if user is not None
            else dummy_hash
        )

        if stored_hash is None:
            raise BadRequest(
                f"Password field {self._password_field} not found on user model"
            )

        is_valid, new_hash = self._hasher.check(credentials.password, stored_hash)
        if user is None or not is_valid:
            raise AuthenticationError("Invalid credentials", "User not found")

        # Update user new password hash
        if new_hash is not None:
            user = await self._user_repo.update(user, {self._password_field: new_hash})

        return IdentityData(
            provider=self.provider_name,
            provider_user_id=str(getattr(user, "id")),
            meta_data={"login": credentials.login},
        )
