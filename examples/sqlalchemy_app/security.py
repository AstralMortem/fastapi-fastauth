import uuid

from fastapi import Depends
from fastauth.integration.hooks import HookRegistry
from repositories import UserRepoDep, IdentityRepoDep
from fastauth import FastAuth, FastAuthSettings
from fastauth.conf import JWTSettings
from fastauth.transports.bearer import BearerTransport
from fastauth.transports.cookie import CookieTransport
from fastauth.services.token import TokenService, TokenConfig
from fastauth.services.session import SessionService
from fastauth.strategies.jwt import JWTStrategy
from fastauth.services.identity import IdentityService
from fastauth.services.auth import AuthService
from fastauth.providers.password import PasswordProvider

auth_config = FastAuthSettings(
    jwt=JWTSettings(
        JWT_SECRET_KEY="secret"
    )
)

# Convert to proper user type
def user_to_pk(value: str):
    return uuid.UUID(value)


async def get_token_service():
    return TokenService(
        TokenConfig(
            strategy=JWTStrategy(
                auth_config.jwt,
                user_to_pk
            ),
            lifetime=auth_config.jwt.ACCESS_LIFETIME
        ),
        TokenConfig(
            strategy=JWTStrategy(
                auth_config.jwt,
                user_to_pk
            ),
            lifetime=auth_config.jwt.REFRESH_LIFETIME
        )
    )

async def get_identity_service(user_repo: UserRepoDep, identity_repo: IdentityRepoDep):
    return IdentityService(
        user_repo,
        identity_repo
    )

async def get_auth_service(
        user_repo: UserRepoDep,
        token_service = Depends(get_token_service),
        identity_service = Depends(get_identity_service)):
    return AuthService(
        token_svc=token_service,
        identity_svc=identity_service,
        providers=[PasswordProvider(user_repo=user_repo)],

    )


security = FastAuth(
    auth_config,
    auth_service_dep=get_auth_service,
    transports=[BearerTransport, CookieTransport] # access in header, refresh in cookie
)