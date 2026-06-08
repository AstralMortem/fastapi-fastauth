from typing import Generic, Protocol

from ..conf import BaseFastAuthSettings
from ..types.provider import BaseAuthProvider
from ..types.generic import UserT, PK
from ..types.dto import IdentityData
from ..utils.passwords import BasePassworHasher, Argon2Hasher
from ..types.repositories import UserRepository
from ..exceptions import UserNotFound, BadRequest


class PasswordCredentials(Protocol):
    login: str
    password: str


class PasswordProvider(BaseAuthProvider, Generic[UserT, PK]):
    provider_name = "password"

    def __init__(
        self,
        config: BaseFastAuthSettings,
        user_repo: UserRepository[UserT, PK],
        hasher: BasePassworHasher = Argon2Hasher(),
    ):
        self.config = config
        self.user_repo = user_repo
        self.hasher = hasher

    async def authenticate(self, credentials: PasswordCredentials) -> IdentityData:
        user = await self.user_repo.get_by_field(
            self.config.USER_LOGIN_FIELD_NAME, credentials.login
        )
        if user is None:
            raise UserNotFound

        hashed_password = getattr(user, self.config.USER_PASSWORD_FIELD_NAME, None)
        if hashed_password is None:
            raise BadRequest("Invalid password field name")

        is_valid, new_hash = self.hasher.check(credentials.password, hashed_password)
        if not is_valid:
            raise BadRequest("Invalid password")
        # Update user new password hash
        if new_hash is not None:
            user = await self.user_repo.update(
                user, {self.config.USER_PASSWORD_FIELD_NAME: new_hash}
            )

        return IdentityData(
            provider=self.provider_name,
            provider_user_id=credentials.login,
        )
