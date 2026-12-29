from fastapi import APIRouter, Request
from pydantic import BaseModel

from fastauth import FastAuth
from fastauth.core.exceptions import AuthenticationError
from fastauth.services.auth import AuthService


class LoginRequest(BaseModel):
    login: str
    password: str


class TokenResponse(BaseModel):
    """Tokens delivered as cookies are not repeated in the body"""

    token_type: str = "bearer"
    access_token: str | None = None
    refresh_token: str | None = None


def get_auth_router(
    security: FastAuth,
    login_body: type[BaseModel] = LoginRequest,
    *,
    prefix: str = "/auth",
    tags: list[str] | None = None,
    provider: str = "password",
):
    router = APIRouter(prefix=prefix, tags=tags or ["Auth"])

    @router.post("/login", response_model=TokenResponse)
    async def login(body: login_body, service: AuthService = security.Service):
        tokens = await service.login(body, provider_name=provider)
        return await security.login_response(tokens)

    @router.post("/refresh", response_model=TokenResponse)
    async def refresh(request: Request, service: AuthService = security.Service):
        refresh_token = await security.extract_refresh_token(request)
        if refresh_token is None:
            raise AuthenticationError("Refresh token required")
        tokens = await service.refresh(refresh_token)
        return await security.login_response(tokens)

    @router.post("/logout", status_code=204)
    async def logout(request: Request, service: AuthService = security.Service):
        access_token = await security._access_transport.extract(request)
        if access_token is None:
            raise AuthenticationError()
        await service.logout(
            access_token, await security.extract_refresh_token(request)
        )
        return await security.logout_response()

    return router
