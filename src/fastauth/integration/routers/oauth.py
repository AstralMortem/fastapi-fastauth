from fastapi import APIRouter, Query, Request, Response
from typing import Awaitable, Callable

from pydantic import BaseModel
from fastauth.core.entities import UserT
from fastauth.core.identity import IdentityData
from fastauth import FastAuth
from fastauth.core.exceptions import DisabledFeature, InvalidToken


def get_oauth_router(
    security: FastAuth,
    response_body: type[BaseModel],
    *,
    prefix: str = "/auth/oauth",
    tags: list[str] | None = None,
    create_user_callback: Callable[[IdentityData], Awaitable[UserT]] | None = None,
):
    router = APIRouter(prefix=prefix, tags=tags or ["Auth"])

    def _get_redirect_uri(provider: str, request: Request):
        try:
            params = security.settings.oauth[provider]
        except KeyError:
            raise DisabledFeature(f"Provider {provider} not configured")
        params.REDIRECT_URI or request.url_for("oauth_callback", provider=provider)

    def _create_state_token(provider: str):
        try:
            from fastauth.utils.jwt_tokens import JWTToken

            return JWTToken(sub=provider).encode(
                security.settings.jwt.JWT_SECRET_KEY.get_secret_value(),
                security.settings.STATE_TOKEN_LIFETIME,
                security.settings.jwt.JWT_ALGORITHM,
            )
        except ImportError:
            return None

    def _verify_state_token(provider: str, state: str):
        try:
            from fastauth.utils.jwt_tokens import JWTToken

            try:
                token = JWTToken.decode(
                    token,
                    security.settings.jwt.JWT_SECRET_KEY.get_secret_value(),
                    security.settings.jwt.JWT_ALGORITHM,
                )
                assert token.sub == provider
                return None
            except Exception as e:
                raise InvalidToken("Invalid state token")
        except ImportError:
            return None

    @router.get("/{provider}/redirect")
    async def oauth_redirect(
        request: Request,
        provider: str,
        scopes: list[str] | None = Query(None),
        service=security.Service,
    ):
        state = _create_state_token(provider)
        redirect_uri = _get_redirect_uri(provider, request)
        return {
            "url": await service.get_oauth_redirect_url(
                provider, redirect_uri, state, scopes
            )
        }

    @router.get("/{provider}/callback", response_model=response_body)
    async def oauth_callback(
        provider: str,
        request: Request,
        code: str = Query(),
        state: str | None = Query(),
        service=security.Service,
    ):

        _verify_state_token(provider, state)
        redirect_uri = _get_redirect_uri(provider, request)
        creds = type("Credentials", (), {"redirect_uri": redirect_uri, "code": code})
        tokens = await service.login(
            creds, provider_name=provider, create_user_callback=create_user_callback
        )

        response = Response()
        security._access_transport.attach(response, tokens.access_token)
        if security._refresh_transport:
            security._refresh_transport.attach(response, tokens.refresh_token)
        return response
