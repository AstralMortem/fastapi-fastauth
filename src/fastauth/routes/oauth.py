import secrets

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from ..core.exceptions import (
    AuthenticationError,
    InvalidToken,
    NotFound,
    TwoFactorRequired,
)
from ..core.token import TokenPayload
from ..fastauth import FastAuth
from ..providers.oauth import OAuthCredentials, OAuthProvider
from ..services.auth import AuthService
from ..services.identity import CreateUser
from ..strategies.jwt import JWTStrategy
from ..utils.time import now_exp
from .auth import TokenResponse

STATE_COOKIE = "fastauth_oauth_state"
STATE_TYPE = "oauth_state"


def get_oauth_router(
    security: FastAuth,
    *,
    prefix: str = "/auth/oauth",
    tags: list[str] | None = None,
    create_user: CreateUser | None = None,
):
    """
    :param create_user: creates a user from IdentityData. By default a user is created
        with the email of the external account
    """
    router = APIRouter(prefix=prefix, tags=tags or ["OAuth"])
    state_strategy = JWTStrategy(security.settings)

    def _get_provider(service: AuthService, name: str) -> OAuthProvider:
        provider = service.get_provider(name)
        if not isinstance(provider, OAuthProvider):
            raise NotFound(f"Login provider {name} not found")
        return provider

    def _get_redirect_uri(provider: OAuthProvider, request: Request) -> str:
        return provider.redirect_uri or str(
            request.url_for("oauth_callback", provider=provider.provider_name)
        )

    @router.get("/{provider}/redirect")
    async def oauth_redirect(
        request: Request,
        provider: str,
        scopes: list[str] | None = Query(None),
        service: AuthService = security.Service,
    ):
        oauth = _get_provider(service, provider)
        redirect_uri = _get_redirect_uri(oauth, request)
        lifetime = security.settings.STATE_TOKEN_EXPIRE_SECONDS
        iat, exp = now_exp(lifetime)
        payload = TokenPayload(sub=provider, type=STATE_TYPE, iat=iat, exp=exp)
        url = await oauth.get_authorization_url(
            redirect_uri, await state_strategy.create(payload), scopes
        )
        response = JSONResponse({"url": url})
        # Proves in the callback that the login was started by the same browser
        response.set_cookie(
            STATE_COOKIE,
            str(payload.jti),
            max_age=lifetime,
            httponly=True,
            secure=security.settings.COOKIE_SECURE,
            samesite="lax",
        )
        return response

    @router.get("/{provider}/callback", response_model=TokenResponse)
    async def oauth_callback(
        provider: str,
        request: Request,
        state: str = Query(),
        code: str | None = Query(None),
        error: str | None = Query(None),
        service: AuthService = security.Service,
    ):
        oauth = _get_provider(service, provider)
        payload = await state_strategy.verify(state)
        nonce = request.cookies.get(STATE_COOKIE, "")
        if (
            payload.type != STATE_TYPE
            or payload.sub != provider
            or not secrets.compare_digest(str(payload.jti).encode(), nonce.encode())
        ):
            raise InvalidToken("Invalid OAuth state")
        if code is None:
            raise AuthenticationError(f"OAuth provider error: {error}")

        credentials = OAuthCredentials(code, _get_redirect_uri(oauth, request))
        try:
            tokens = await service.login(credentials, provider, create_user=create_user)
            response = await security.login_response(tokens)
        except TwoFactorRequired as e:
            # Returned, because an exception would roll back the database session
            response = e.to_response()
        response.delete_cookie(STATE_COOKIE)
        return response

    return router
