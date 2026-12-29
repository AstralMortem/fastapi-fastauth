import asyncio
import hashlib
import secrets
from typing import Any, Generic

from ..core.entities import PK, UserT
from ..core.exceptions import BadRequest, InvalidToken
from .auth import AuthService

VERIFICATION = "verification"
PASSWORD_RESET = "password_reset"


class AccountService(Generic[UserT, PK]):
    """Signup, email verification, password reset and profile update"""

    def __init__(self, auth: AuthService[UserT, PK]):
        self._auth = auth
        self._settings = auth.settings
        self._users = auth.users
        # Users must not set these, whatever fields the request schema allows
        self._protected = {
            "id",
            "is_active",
            "is_verified",
            "is_superuser",
            "roles",
            "extra_permissions",
            "totp_secret",
            "totp_enabled",
            "totp_last_counter",
            "totp_failures",
            self._settings.USER_PASSWORD_FIELD,
        }

    async def signup(self, payload: dict[str, Any]) -> UserT:
        """
        :param payload: user fields and a plain text "password"
        """
        data = self._remove_protected(payload)
        await self._check_login_is_free(data[self._settings.USER_LOGIN_FIELD])
        data[self._settings.USER_PASSWORD_FIELD] = await self._hash(
            data.pop("password")
        )
        user = await self._users.create(data)
        await self._auth.hooks.emit("on_register", user, None)
        return user

    async def update(self, user: UserT, payload: dict[str, Any]) -> UserT:
        data = self._remove_protected(payload)
        data.pop("password", None)  # changed with a password reset

        login_field = self._settings.USER_LOGIN_FIELD
        for field in {login_field, "email"} & data.keys():
            if data[field] is None or data[field] == getattr(user, field):
                del data[field]
        if login_field in data:
            await self._check_login_is_free(data[login_field])
        if "email" in data and hasattr(user, "is_verified"):
            data["is_verified"] = False
        return await self._users.update(user, data) if data else user

    async def request_verification(self, email: str) -> None:
        """Silent if there is nothing to verify, to not reveal who has an account"""
        user = await self._users.get_by_field("email", email)
        if user is None or not getattr(user, "is_active", True) or user.is_verified:
            return
        token, _ = await self._auth.create_token(
            user.id,
            VERIFICATION,
            self._settings.VERIFICATION_TOKEN_EXPIRE_SECONDS,
            claims={"email": email},
        )
        await self._auth.hooks.emit("on_verification_requested", user, token)

    async def verify(self, token: str) -> UserT:
        payload = await self._auth.verify_token(token, VERIFICATION)
        user = await self._users.get(payload.sub)
        if user is None or user.email != payload.claims.get("email"):
            raise InvalidToken()
        if not user.is_verified:
            user = await self._users.update(user, {"is_verified": True})
            await self._auth.hooks.emit("on_verified", user)
        return user

    async def request_password_reset(self, email: str) -> None:
        """Silent if the user does not exist, to not reveal who has an account"""
        user = await self._users.get_by_field("email", email)
        if user is None or not getattr(user, "is_active", True):
            return
        token, _ = await self._auth.create_token(
            user.id,
            PASSWORD_RESET,
            self._settings.RESET_TOKEN_EXPIRE_SECONDS,
            claims={"fingerprint": self._fingerprint(user)},
        )
        await self._auth.hooks.emit("on_password_reset_requested", user, token)

    async def reset_password(self, token: str, new_password: str) -> UserT:
        payload = await self._auth.verify_token(token, PASSWORD_RESET)
        user = await self._users.get(payload.sub)
        if (
            user is None
            or not getattr(user, "is_active", True)
            or not secrets.compare_digest(
                payload.claims.get("fingerprint", ""), self._fingerprint(user)
            )
        ):
            raise InvalidToken()
        user = await self._users.update(
            user, {self._settings.USER_PASSWORD_FIELD: await self._hash(new_password)}
        )
        # Whoever knew the old password is logged out
        await self._auth.revoke_all_sessions(user.id)
        await self._auth.hooks.emit("on_password_reset", user)
        return user

    def _fingerprint(self, user: UserT) -> str:
        """Changes with the password, so a reset token works only once"""
        current = getattr(user, self._settings.USER_PASSWORD_FIELD) or ""
        return hashlib.sha256(current.encode()).hexdigest()

    def _remove_protected(self, payload: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in payload.items() if k not in self._protected}

    async def _check_login_is_free(self, login: str) -> None:
        field = self._settings.USER_LOGIN_FIELD
        if await self._users.get_by_field(field, login) is not None:
            raise BadRequest("User already exists")

    async def _hash(self, password: str) -> str:
        # Hashing is slow on purpose, keep it off the event loop
        return await asyncio.to_thread(self._auth.hasher.hash, password)
