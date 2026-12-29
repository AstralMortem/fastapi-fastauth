import uuid
from typing import Any, Callable, Generic

from ..conf import FastAuthSettings
from ..core.context import Principal, SecurityContext
from ..core.entities import PK, SessionT, UserT
from ..core.exceptions import (
    AuthenticationError,
    DisabledFeature,
    InvalidToken,
    NotFound,
    RefreshTokenReused,
    SessionRevoked,
    TokenExpired,
    TwoFactorRequired,
)
from ..core.token import IssuedTokens, TokenPayload
from ..hooks import HookRegistry
from ..ports.provider import AuthProvider
from ..ports.repositories import (
    IdentityRepository,
    PermissionRepository,
    RoleRepository,
    SessionRepository,
    UserRepository,
)
from ..ports.strategy import TokenStrategy
from ..providers.password import PasswordProvider
from ..strategies.jwt import JWTStrategy
from ..utils.passwords import PasswordHasher, default_hasher
from ..utils.time import is_expired, now_exp
from .identity import CreateUser, IdentityService


TWO_FACTOR = "two_factor"


class AuthService(Generic[UserT, PK]):
    """Login, refresh, logout and access checks.

    Only settings and users are required. Every other argument turns on a feature.
    """

    def __init__(
        self,
        settings: FastAuthSettings,
        users: UserRepository[UserT, PK],
        *,
        providers: list[AuthProvider] | None = None,
        sessions: SessionRepository | None = None,
        identities: IdentityRepository | None = None,
        roles: RoleRepository[PK] | None = None,
        permissions: PermissionRepository[PK] | None = None,
        access_strategy: TokenStrategy | None = None,
        refresh_strategy: TokenStrategy | None = None,
        parse_id: Callable[[str], PK] = uuid.UUID,
        hasher: PasswordHasher = default_hasher,
    ):
        """
        :param providers: login methods in addition to the password
        :param sessions: server side sessions, makes logout work with JWT tokens
        :param identities: external accounts, required for OAuth
        :param access_strategy: JWT by default
        :param refresh_strategy: same as access_strategy by default
        :param parse_id: converts the user id from a token, use int for integer ids
        """
        self.settings = settings
        self.users = users
        self.hasher = hasher
        self.hooks = HookRegistry()  # replaced by FastAuth.hooks
        self.identities = (
            IdentityService(settings, users, identities, hasher) if identities else None
        )
        self._sessions = sessions
        self._roles = roles
        self._permissions = permissions
        self._access_strategy = access_strategy or JWTStrategy(settings)
        self._refresh_strategy = refresh_strategy or self._access_strategy
        self._parse_id = parse_id

        password = PasswordProvider(
            users,
            hasher,
            login_field=settings.USER_LOGIN_FIELD,
            password_field=settings.USER_PASSWORD_FIELD,
        )
        self._providers: dict[str, AuthProvider] = {
            p.provider_name: p for p in [password, *(providers or [])]
        }

    def get_provider(self, name: str) -> AuthProvider:
        if name not in self._providers:
            raise NotFound(f"Login provider {name} not found")
        return self._providers[name]

    async def login(
        self,
        credentials: Any,
        provider_name: str = "password",
        *,
        scopes: list[str] | None = None,
        claims: dict[str, Any] | None = None,
        create_user: CreateUser | None = None,
    ) -> IssuedTokens:
        """Raises TwoFactorRequired if the user has to enter a code as well"""
        provider = self.get_provider(provider_name)
        await self.hooks.emit("before_login", provider_name, credentials)
        try:
            data = await provider.authenticate(credentials)
        except AuthenticationError as e:
            await self.hooks.emit("on_login_failed", provider_name, credentials, e)
            raise

        identity, created = None, False
        if data.user_id is not None:
            user = await self.users.get(self._parse_id(str(data.user_id)))
        elif self.identities is not None:
            user, identity, created = await self.identities.resolve_user(
                data, create_user
            )
        else:
            raise DisabledFeature(
                f"Pass identities to AuthService to use {provider_name}"
            )

        self._check_user(user)
        if created:
            await self.hooks.emit("on_register", user, identity)

        if getattr(user, "totp_enabled", False):
            token, _ = await self.create_token(
                user.id, TWO_FACTOR, 60 * 5, scopes=scopes, claims=claims
            )
            raise TwoFactorRequired(token)
        return await self.complete_login(user, identity, scopes=scopes, claims=claims)

    async def complete_login(
        self,
        user: UserT,
        identity: Any = None,
        *,
        scopes: list[str] | None = None,
        claims: dict[str, Any] | None = None,
    ) -> IssuedTokens:
        """Open a session and issue tokens, the user must be authenticated already"""
        refresh_jti = uuid.uuid4()
        session = await self._open_session(user.id, refresh_jti)
        tokens = await self._issue(
            user.id, session.id if session else None, refresh_jti, scopes, claims
        )
        await self.hooks.emit("on_login", tokens, user, identity, session)
        return tokens

    async def refresh(self, refresh_token: str) -> IssuedTokens:
        """Each refresh token works once.

        With sessions, using it again means it was stolen: the session is closed and
        RefreshTokenReused is raised. Commit the database session in that case too.
        """
        payload = await self.verify_token(refresh_token, "refresh")
        await self._validate_session(payload)
        user = await self.get_user(payload.sub)
        refresh_jti = uuid.uuid4()
        if self._sessions is None:
            await self._refresh_strategy.revoke(refresh_token)
        # Not revoked with sessions, to recognize a token that is used again
        elif not await self._sessions.rotate(
            payload.session_id, payload.jti, refresh_jti
        ):
            await self._sessions.revoke(payload.session_id)
            raise RefreshTokenReused()
        tokens = await self._issue(
            user.id, payload.session_id, refresh_jti, payload.scopes, payload.claims
        )
        await self.hooks.emit("on_refresh", tokens)
        return tokens

    async def logout(
        self, access_token: str | None, refresh_token: str | None = None
    ) -> None:
        """Never fails, so a client with expired tokens can still log out"""
        logged_out = None
        for token, type in ((access_token, "access"), (refresh_token, "refresh")):
            if not token:
                continue
            try:
                payload = await self.verify_token(token, type)
            except TokenExpired as e:
                payload = e.payload
            except InvalidToken:
                continue
            await self._strategy(type).revoke(token)
            if self._sessions and payload.session_id:
                await self._sessions.revoke(payload.session_id)
            logged_out = logged_out or payload
        if logged_out:
            await self.hooks.emit("on_logout", logged_out)

    async def get_security_context(self, access_token: str) -> SecurityContext[PK]:
        payload = await self.verify_token(access_token, "access")
        await self._validate_session(payload)

        # Not gathered: repositories share one AsyncSession, which is not
        # concurrency safe
        roles = await self._roles.roles_for(payload.sub) if self._roles else frozenset()
        permissions = (
            await self._permissions.permissions_for(payload.sub)
            if self._permissions
            else frozenset()
        )
        ctx = SecurityContext(
            principal=Principal(id=payload.sub),
            session_id=payload.session_id,
            permissions=permissions | frozenset(payload.scopes),
            roles=roles,
        )
        await self.hooks.emit("on_security_context", ctx)
        return ctx

    async def get_user(self, user_id: PK) -> UserT:
        """Load a user who is allowed to log in"""
        user = await self.users.get(user_id)
        self._check_user(user)
        return user

    async def create_token(
        self,
        user_id: PK,
        type: str,
        lifetime: int,
        *,
        jti: uuid.UUID | None = None,
        session_id: uuid.UUID | None = None,
        scopes: list[str] | None = None,
        claims: dict[str, Any] | None = None,
    ) -> tuple[str, TokenPayload[PK]]:
        iat, exp = now_exp(lifetime)
        payload = TokenPayload(
            sub=user_id,
            type=type,
            jti=jti or uuid.uuid4(),
            iat=iat,
            exp=exp,
            session_id=session_id,
            scopes=scopes or [],
            claims=claims or {},
        )
        return await self._strategy(type).create(payload), payload

    async def verify_token(self, token: str, type: str) -> TokenPayload[PK]:
        try:
            payload = await self._strategy(type).verify(token)
        except TokenExpired as e:
            if e.payload is None:
                raise
            e.payload = self._check_payload(e.payload, type)
            raise
        return self._check_payload(payload, type)

    def _check_payload(self, payload: TokenPayload, type: str) -> TokenPayload[PK]:
        if payload.type != type:
            raise InvalidToken(f"{type} token required")
        try:
            payload.sub = self._parse_id(str(payload.sub))
        except ValueError as e:
            raise InvalidToken() from e
        return payload

    def _strategy(self, type: str) -> TokenStrategy:
        return self._refresh_strategy if type == "refresh" else self._access_strategy

    async def _issue(
        self,
        user_id: PK,
        session_id: uuid.UUID | None,
        refresh_jti: uuid.UUID,
        scopes: list[str] | None,
        claims: dict[str, Any] | None,
    ) -> IssuedTokens:
        extra = {"session_id": session_id, "scopes": scopes, "claims": claims}
        access = await self.create_token(
            user_id, "access", self.settings.ACCESS_TOKEN_EXPIRE_SECONDS, **extra
        )
        if not self.settings.USE_REFRESH_TOKEN:
            return IssuedTokens(*access)
        # Keeps scopes and claims, so they survive a refresh
        refresh = await self.create_token(
            user_id,
            "refresh",
            self.settings.REFRESH_TOKEN_EXPIRE_SECONDS,
            jti=refresh_jti,
            **extra,
        )
        return IssuedTokens(*access, *refresh)

    async def list_sessions(self, user_id: PK) -> list[SessionT]:
        sessions = await self._require_sessions().list_for_user(user_id)
        return [s for s in sessions if not is_expired(s.expires_at)]

    async def revoke_session(self, user_id: PK, session_id: uuid.UUID) -> None:
        session = await self._require_sessions().get(session_id)
        if session is None or session.user_id != user_id:
            raise NotFound("Session not found")
        await self._sessions.revoke(session_id)

    def _require_sessions(self) -> SessionRepository:
        if self._sessions is None:
            raise DisabledFeature("Pass sessions to AuthService to use sessions")
        return self._sessions

    async def revoke_all_sessions(self, user_id: PK) -> None:
        """Log out everywhere. Does nothing if sessions are not enabled"""
        if self._sessions is not None:
            for session in await self._sessions.list_for_user(user_id):
                await self._sessions.revoke(session.id)

    def _check_user(self, user: UserT | None) -> None:
        if user is None or not getattr(user, "is_active", True):
            raise AuthenticationError("User not found or inactive")
        if self.settings.REQUIRE_VERIFIED_USER and not getattr(
            user, "is_verified", True
        ):
            raise AuthenticationError("User is not verified")

    async def _open_session(
        self, user_id: PK, refresh_jti: uuid.UUID
    ) -> SessionT | None:
        if self._sessions is None:
            return None
        created_at, expires_at = now_exp(self.settings.SESSION_EXPIRE_SECONDS)
        return await self._sessions.create(
            {
                "id": uuid.uuid4(),
                "user_id": user_id,
                "created_at": created_at,
                "expires_at": expires_at,
                "is_active": True,
                "refresh_jti": refresh_jti,
            }
        )

    async def _validate_session(self, payload: TokenPayload[PK]) -> None:
        if self._sessions is None:
            return
        # Tokens issued before sessions were enabled have no session, reject them
        session = (
            await self._sessions.get(payload.session_id) if payload.session_id else None
        )
        if session is None or not session.is_active or is_expired(session.expires_at):
            raise SessionRevoked()
