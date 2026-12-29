import secrets
from typing import Awaitable, Callable

import jwt
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from fastauth import FastAuth
from fastauth.core.entities import UserT
from fastauth.core.exceptions import AuthenticationError, DisabledFeature, InvalidToken
from fastauth.core.identity import IdentityData
from fastauth.services.auth import AuthService
from fastauth.utils.jwt_tokens import JWTToken

from .auth_router import TokenResponse

STATE_COOKIE = "fastauth_oauth_state"


def get_oauth_router(
    security: FastAuth,
    *,
    prefix: str = "/auth/oauth",
    tags: list[str] | None = None,
    create_user_callback: Callable[[IdentityData], Awaitable[UserT]] | None = None,
):
    if security.settings.jwt is None:
        raise ValueError("OAuth router needs FastAuthSettings.jwt to sign the state")

    router = APIRouter(prefix=prefix, tags=tags or ["Auth"])
    secret = security.settings.jwt.JWT_SECRET_KEY.get_secret_value()

    def _get_redirect_uri(provider: str, request: Request) -> str:
        try:
            params = security.settings.oauth[provider]
        except KeyError:
            raise DisabledFeature(f"Provider {provider} not configured")
        return params.REDIRECT_URI or str(
            request.url_for("oauth_callback", provider=provider)
        )

    def _verify_state(provider: str, state: str, nonce: str | None):
        """The nonce cookie proves the login was started by this very browser"""
        try:
            token = JWTToken.decode(state, secret, audience="fastauth:oauth-state")
        except jwt.PyJWTError as e:
            raise InvalidToken("Invalid state token") from e
        if (
            token.sub != provider
            or nonce is None
            or not secrets.compare_digest(token.jti.encode(), nonce.encode())
        ):
            raise InvalidToken("Invalid state token")

    @router.get("/{provider}/redirect")
    async def oauth_redirect(
        request: Request,
        provider: str,
        scopes: list[str] | None = Query(None),
        service: AuthService = security.Service,
    ):
        state = JWTToken(sub=provider, aud="fastauth:oauth-state")
        lifetime = security.settings.STATE_TOKEN_LIFETIME
        redirect_uri = _get_redirect_uri(provider, request)
        url = await service.get_oauth_redirect_url(
            provider, redirect_uri, state.encode(secret, lifetime), scopes
        )
        response = JSONResponse({"url": url})
        response.set_cookie(
            STATE_COOKIE,
            state.jti,
            max_age=lifetime,
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https" or redirect_uri.startswith("https:"),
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
        _verify_state(provider, state, request.cookies.get(STATE_COOKIE))
        if code is None:
            raise AuthenticationError(f"OAuth provider error: {error}")

        redirect_uri = _get_redirect_uri(provider, request)
        creds = type("Credentials", (), {"redirect_uri": redirect_uri, "code": code})
        tokens = await service.login(
            creds, provider_name=provider, create_user_callback=create_user_callback
        )
        response = await security.login_response(tokens)
        response.delete_cookie(STATE_COOKIE)
        return response

    return router
