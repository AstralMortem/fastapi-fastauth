import uuid
from ..utils.time import now
from ..core.entities import PK, UserT, IdentityT
from ..core.identity import IdentityData
from ..core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    UserNotFound,
    DisabledFeature,
    BadRequest,
    IdentityNotFound,
)
from ..ports.repositories import IdentityRepository, UserRepository
from typing import Awaitable, Callable, Generic


class IdentityService(Generic[UserT, PK, IdentityT]):
    def __init__(
        self,
        user_repo: UserRepository[UserT, PK],
        identity_repo: IdentityRepository[IdentityT, PK],
        autoregister: bool = False,
    ):
        self._user_repo = user_repo
        self._identity_repo = identity_repo
        self._autoregister = autoregister

    async def resolve_user(
        self,
        identity_data: IdentityData,
        create_user: Callable[[IdentityData], Awaitable[UserT]] | None = None,
    ) -> tuple[UserT, IdentityT, bool]:
        was_created = False
        identity = await self._identity_repo.get_by_provider(
            identity_data.provider, identity_data.provider_user_id
        )
        if identity is not None:
            if identity_data.meta_data:
                identity = await self._identity_repo.update(
                    identity, {"meta_data": identity_data.meta_data}
                )
            user = await self._user_repo.get(identity.user_id)
            if user is None:
                raise UserNotFound("Identity exists but associated user was not found")
            return user, identity, was_created
        if not self._autoregister:
            raise UserNotFound(
                "User with provided identity not found and autoregistration disabled"
            )

        if create_user is None:
            raise DisabledFeature(
                "autoregister=True, but create_user callback was not provided"
            )

        user = await create_user(identity_data)
        identity = await self._identity_repo.create(
            {
                "user_id": user.id,
                "provider": identity_data.provider,
                "provider_user_id": identity_data.provider_user_id,
                "meta_data": identity_data.meta_data,
                "created_at": now(),
            }
        )
        was_created = True
        return user, identity, was_created

    async def attach(self, user_id: PK, identity_data: IdentityData) -> IdentityT:
        existing = await self._identity_repo.get_by_provider(
            identity_data.provider, identity_data.provider_user_id
        )
        if existing is not None:
            raise BadRequest(
                f"Identity {identity_data.provider_user_id} from provider {identity_data.provider} already attached to an account"
            )

        return await self._identity_repo.create(
            {
                "user_id": user_id,
                "provider": identity_data.provider,
                "provider_user_id": identity_data.provider_user_id,
                "meta_data": identity_data.meta_data,
                "created_at": now(),
            }
        )

    async def detach(self, user_id: PK, identity_id: uuid.UUID) -> None:
        count = await self._identity_repo.count_for_user(user_id)
        if count <= 1:
            raise BadRequest("Cannot detach last identity - user would be locked out")
        identity = await self._identity_repo.get(identity_id)
        if identity is None:
            raise IdentityNotFound()
        if identity.user_id != user_id:
            raise AuthorizationError("Identity does not belong to this user")
        await self._identity_repo.delete(identity)

    async def get_active_user(self, user_id: PK) -> UserT:
        user = await self._user_repo.get(user_id)
        if user is None:
            raise AuthenticationError("User not found")
        self.assert_active(user)
        return user

    @staticmethod
    def assert_active(user: UserT) -> None:
        if not getattr(user, "is_active", True):
            raise AuthenticationError("User is inactive")

    async def list_for_user(self, user_id: PK) -> list[IdentityT]:
        return await self._identity_repo.list_for_user(user_id)

    async def get_by_provider(self, provider: str, provider_user_id: str) -> IdentityT:
        identity = await self._identity_repo.get_by_provider(provider, provider_user_id)
        if identity is None:
            raise IdentityNotFound()
        return identity
