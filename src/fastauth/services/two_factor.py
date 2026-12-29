from dataclasses import dataclass
from typing import Generic

from ..core.entities import PK, UserT
from ..core.exceptions import BadRequest, InvalidTwoFactorCode
from ..core.token import IssuedTokens
from ..utils import totp
from .auth import TWO_FACTOR, AuthService

MAX_FAILURES = 5
LOCK_PERIODS = 10  # 5 minutes


@dataclass(slots=True)
class TOTPCredentials:
    login: str
    code: str


class TwoFactorService(Generic[UserT, PK]):
    """Codes from an authenticator app. The user model needs TwoFactorUserMixin.

    InvalidTwoFactorCode counts a failed attempt, commit the database session when
    you catch it.
    """

    def __init__(self, auth: AuthService[UserT, PK]):
        self._auth = auth

    async def setup(self, user: UserT) -> tuple[str, str]:
        """Return (secret, uri for the QR code). Not active until enable()"""
        if user.totp_enabled:
            raise BadRequest("Two-factor login is already enabled")
        secret = totp.generate_secret()
        await self._auth.users.update(user, {"totp_secret": secret})
        settings = self._auth.settings
        account = str(getattr(user, settings.USER_LOGIN_FIELD))
        return secret, totp.provisioning_uri(secret, account, settings.TOTP_ISSUER)

    async def enable(self, user: UserT, code: str) -> None:
        if user.totp_enabled or not user.totp_secret:
            raise BadRequest("Call setup first")
        await self._check_code(user, code)
        await self._auth.users.update(user, {"totp_enabled": True})

    async def disable(self, user: UserT, code: str) -> None:
        if not user.totp_enabled:
            raise BadRequest("Two-factor login is not enabled")
        await self._check_code(user, code)
        await self._auth.users.update(
            user, {"totp_enabled": False, "totp_secret": None}
        )

    async def login(self, token: str, code: str) -> IssuedTokens:
        """
        :param token: from TwoFactorRequired
        """
        payload = await self._auth.verify_token(token, TWO_FACTOR)
        user = await self._auth.get_user(payload.sub)
        if not user.totp_enabled:
            raise BadRequest("Two-factor login is not enabled")

        credentials = TOTPCredentials(str(user.id), code)
        await self._auth.hooks.emit("before_login", "totp", credentials)
        try:
            await self._check_code(user, code)
        except InvalidTwoFactorCode as e:
            await self._auth.hooks.emit("on_login_failed", "totp", credentials, e)
            raise
        return await self._auth.complete_login(
            user, scopes=payload.scopes, claims=payload.claims
        )

    async def _check_code(self, user: UserT, code: str) -> None:
        counter = totp.find_counter(user.totp_secret, code, user.totp_last_counter)
        if counter is not None:
            # A code works only once
            await self._auth.users.update(
                user, {"totp_last_counter": counter, "totp_failures": 0}
            )
            return

        # shortcut: parallel requests can get a few extra attempts, use the
        # before_login hook with an atomic counter if that matters
        failures = {"totp_failures": user.totp_failures + 1}
        if failures["totp_failures"] >= MAX_FAILURES:
            # Codes of the next periods are treated as already used
            failures = {
                "totp_failures": 0,
                "totp_last_counter": totp.current_counter() + LOCK_PERIODS,
            }
        await self._auth.users.update(user, failures)
        raise InvalidTwoFactorCode()
