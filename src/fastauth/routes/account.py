from fastapi import APIRouter
from pydantic import BaseModel, EmailStr

from ..fastauth import FastAuth
from ..schemas import BaseUserCreate, BaseUserRead, BaseUserUpdate, NewPassword
from ..services.account import AccountService


class EmailRequest(BaseModel):
    email: EmailStr


class TokenRequest(BaseModel):
    token: str


class ResetPasswordRequest(TokenRequest):
    new_password: NewPassword


def get_signup_router(
    security: FastAuth,
    user_create: type[BaseUserCreate],
    user_read: type[BaseUserRead],
    *,
    prefix: str = "/auth",
    tags: list[str] | None = None,
):
    router = APIRouter(prefix=prefix, tags=tags or ["Auth"])

    @router.post("/signup", response_model=user_read, status_code=201)
    async def signup(payload: user_create, account: AccountService = security.Account):
        return await account.signup(payload.model_dump())

    return router


def get_users_router(
    security: FastAuth,
    user_read: type[BaseUserRead],
    user_update: type[BaseUserUpdate],
    *,
    prefix: str = "/users",
    tags: list[str] | None = None,
):
    router = APIRouter(prefix=prefix, tags=tags or ["Users"])

    @router.get("/me", response_model=user_read)
    async def get_me(user=security.current_user()):
        return user

    @router.patch("/me", response_model=user_read)
    async def update_me(
        payload: user_update,
        user=security.current_user(),
        account: AccountService = security.Account,
    ):
        return await account.update(user, payload.model_dump(exclude_unset=True))

    return router


def get_verification_router(
    security: FastAuth, *, prefix: str = "/auth", tags: list[str] | None = None
):
    """Send the token from the on_verification_requested hook"""
    router = APIRouter(prefix=prefix, tags=tags or ["Auth"])

    @router.post("/request-verification", status_code=202)
    async def request_verification(
        body: EmailRequest, account: AccountService = security.Account
    ) -> None:
        await account.request_verification(body.email)

    @router.post("/verify", status_code=204)
    async def verify(
        body: TokenRequest, account: AccountService = security.Account
    ) -> None:
        await account.verify(body.token)

    return router


def get_reset_password_router(
    security: FastAuth, *, prefix: str = "/auth", tags: list[str] | None = None
):
    """Send the token from the on_password_reset_requested hook"""
    router = APIRouter(prefix=prefix, tags=tags or ["Auth"])

    @router.post("/forgot-password", status_code=202)
    async def forgot_password(
        body: EmailRequest, account: AccountService = security.Account
    ) -> None:
        await account.request_password_reset(body.email)

    @router.post("/reset-password", status_code=204)
    async def reset_password(
        body: ResetPasswordRequest, account: AccountService = security.Account
    ) -> None:
        await account.reset_password(body.token, body.new_password)

    return router
