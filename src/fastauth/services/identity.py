import secrets
import uuid
from typing import Awaitable, Callable, Generic

from ..conf import FastAuthSettings
from ..core.entities import PK, IdentityT, UserT
from ..core.exceptions import (
    AuthorizationError,
    BadRequest,
    DisabledFeature,
    IdentityNotFound,
    UserNotFound,
)
from ..core.identity import IdentityData
from ..ports.repositories import IdentityRepository, UserRepository
from ..utils.passwords import PasswordHasher, default_hasher
from ..utils.time import now

CreateUser = Callable[[IdentityData], Awaitable[UserT]]


class IdentityService(Generic[UserT, PK, IdentityT]):
    """External accounts (OAuth) linked to users"""

    def __init__(
        self,
        settings: FastAuthSettings,
        users: UserRepository[UserT, PK],
        identities: IdentityRepository[IdentityT, PK],
        hasher: PasswordHasher = default_hasher,
    ):
        self._settings = settings
        self._users = users
        self._identities = identities
        self._hasher = hasher

    async def resolve_user(
        self, data: IdentityData, create_user: CreateUser | None = None
    ) -> tuple[UserT, IdentityT, bool]:
        """Return (user, identity, was the user created)"""
        identity = await self._identities.get_by_provider(
            data.provider, data.provider_user_id
        )
        if identity is not None:
            if data.meta_data:
                identity = await self._identities.update(
                    identity, {"meta_data": data.meta_data}
                )
            user = await self._users.get(identity.user_id)
            if user is None:
                raise UserNotFound("Identity exists but associated user was not found")
            return user, identity, False

        user = await self._find_by_email(data)
        created = user is None
        if user is None:
            user = await self._create_user(data, create_user)
        return user, await self._create_identity(user.id, data), created

    async def attach(self, user_id: PK, data: IdentityData) -> IdentityT:
        existing = await self._identities.get_by_provider(
            data.provider, data.provider_user_id
        )
        if existing is not None:
            raise BadRequest(f"{data.provider} account is already attached to a user")
        return await self._create_identity(user_id, data)

    async def detach(self, user: UserT, identity_id: uuid.UUID) -> None:
        identity = await self._identities.get(identity_id)
        if identity is None:
            raise IdentityNotFound()
        if identity.user_id != user.id:
            raise AuthorizationError("Identity does not belong to this user")

        has_password = getattr(user, self._settings.USER_PASSWORD_FIELD, None)
        if not has_password and await self._identities.count_for_user(user.id) <= 1:
            raise BadRequest("Cannot detach last identity - user would be locked out")
        await self._identities.delete(identity)

    async def list_for_user(self, user_id: PK) -> list[IdentityT]:
        return await self._identities.list_for_user(user_id)

    async def _find_by_email(self, data: IdentityData) -> UserT | None:
        email = data.meta_data.get("email")
        if not email or self._settings.USER_LOGIN_FIELD != "email":
            return None
        user = await self._users.get_by_field("email", email)
        if user is not None and not self._settings.OAUTH_ASSOCIATE_BY_EMAIL:
            raise BadRequest("User with this email already exists")
        return user

    async def _create_user(
        self, data: IdentityData, create_user: CreateUser | None
    ) -> UserT:
        if not self._settings.AUTOREGISTER_USER:
            raise UserNotFound("Registration with an external account is disabled")
        if create_user is not None:
            return await create_user(data)
        if (
            not data.meta_data.get("email")
            or self._settings.USER_LOGIN_FIELD != "email"
        ):
            raise DisabledFeature("Pass create_user to register users without an email")
        return await self._users.create(
            {
                "email": data.meta_data["email"],
                # Nobody knows it, the user can set one with a password reset
                self._settings.USER_PASSWORD_FIELD: self._hasher.hash(
                    secrets.token_urlsafe()
                ),
            }
        )

    async def _create_identity(self, user_id: PK, data: IdentityData) -> IdentityT:
        return await self._identities.create(
            {
                "user_id": user_id,
                "provider": data.provider,
                "provider_user_id": data.provider_user_id,
                "meta_data": data.meta_data,
                "created_at": now(),
            }
        )
