from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from ..core.exceptions import (
    AuthenticationError,
    RefreshTokenReused,
    TwoFactorRequired,
)
from ..fastauth import FastAuth
from ..services.auth import AuthService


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
    """
    :param login_body: credentials of the provider
    """
    router = APIRouter(prefix=prefix, tags=tags or ["Auth"])

    @router.post("/login", response_model=TokenResponse)
    async def login(body: login_body, service: AuthService = security.Service):
        try:
            tokens = await service.login(body, provider)
        except TwoFactorRequired as e:
            # Returned, because an exception would roll back the database session
            return e.to_response()
        return await security.login_response(tokens)

    if security.settings.USE_REFRESH_TOKEN:

        @router.post("/refresh", response_model=TokenResponse)
        async def refresh(request: Request, service: AuthService = security.Service):
            token = await security.refresh_transport.extract(request)
            if token is None:
                raise AuthenticationError("Refresh token required")
            try:
                tokens = await service.refresh(token)
            except RefreshTokenReused as e:
                # Returned, because an exception would roll back the closed session
                return e.to_response()
            return await security.login_response(tokens)

    @router.post(
        "/logout", status_code=204, dependencies=[Depends(security.transport.scheme)]
    )
    async def logout(request: Request, service: AuthService = security.Service):
        await service.logout(
            await security.transport.extract(request),
            await security.refresh_transport.extract(request),
        )
        return await security.logout_response()

    return router
