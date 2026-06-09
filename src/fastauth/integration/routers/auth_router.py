from fastapi import APIRouter, Body, Request, Response
from fastauth import FastAuth
from fastauth.services.auth import AuthService
from pydantic import BaseModel
from fastauth.core.exceptions import AuthenticationError


def get_auth_router(
    security: FastAuth,
    login_body: type[BaseModel],
    response_body: type[BaseModel] | None = None,
    *,
    prefix: str = "/auth",
    tags: list[str] | None = None,
    provider: str = "password",
):

    router = APIRouter(prefix=prefix, tags=["Auth"] or tags)

    @router.post("/login", response_model=response_body)
    async def login(body: login_body, service: AuthService = security.Service):
        tokens = await service.login(body, provider_name=provider)
        response = Response()
        await security._access_transport.attach(response, tokens.access_token)
        if security._refresh_transport is not None:
            await security._refresh_transport.attach(response, tokens.refresh_token)
        return response

    @router.post("/refresh", response_model=response_body)
    async def refresh(refresh_token=Body(), service: AuthService = security.Service):
        tokens = await service.refresh(refresh_token)
        response = Response()
        await security._access_transport.attach(response, tokens.access_token)
        if security._refresh_transport is not None:
            await security._refresh_transport.attach(response, tokens.refresh_token)
        return response

    @router.post("/logout", status_code=204)
    async def logout(
        requet: Request, refresh_token=Body(), service: AuthService = security.Service
    ):
        access_token = security._access_transport.extract(request)
        if access_token is None:
            raise AuthenticationError()
        await service.logout(access_token, refresh_token)

    return router
