from fastapi import APIRouter, Response
from pydantic import BaseModel

from ..core.exceptions import InvalidTwoFactorCode
from ..fastauth import FastAuth
from ..services.two_factor import TwoFactorService
from .auth import TokenResponse


class CodeRequest(BaseModel):
    code: str


class TwoFactorLoginRequest(CodeRequest):
    token: str


class TwoFactorSetupResponse(BaseModel):
    secret: str
    uri: str


def get_two_factor_router(
    security: FastAuth, *, prefix: str = "/auth/2fa", tags: list[str] | None = None
):
    # InvalidTwoFactorCode is returned, because an exception would roll back
    # the count of failed attempts
    router = APIRouter(prefix=prefix, tags=tags or ["Two-factor"])

    @router.post("/login", response_model=TokenResponse)
    async def login(
        body: TwoFactorLoginRequest, service: TwoFactorService = security.TwoFactor
    ):
        try:
            tokens = await service.login(body.token, body.code)
        except InvalidTwoFactorCode as e:
            return e.to_response()
        return await security.login_response(tokens)

    @router.post("/setup", response_model=TwoFactorSetupResponse)
    async def setup(
        user=security.current_user(), service: TwoFactorService = security.TwoFactor
    ):
        secret, uri = await service.setup(user)
        return TwoFactorSetupResponse(secret=secret, uri=uri)

    @router.post("/enable", status_code=204)
    async def enable(
        body: CodeRequest,
        user=security.current_user(),
        service: TwoFactorService = security.TwoFactor,
    ):
        try:
            await service.enable(user, body.code)
        except InvalidTwoFactorCode as e:
            return e.to_response()
        return Response(status_code=204)

    @router.post("/disable", status_code=204)
    async def disable(
        body: CodeRequest,
        user=security.current_user(),
        service: TwoFactorService = security.TwoFactor,
    ):
        try:
            await service.disable(user, body.code)
        except InvalidTwoFactorCode as e:
            return e.to_response()
        return Response(status_code=204)

    return router
