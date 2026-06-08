from fastauth.service import BaseAuthService, TokenBundle, UUIDUserMixin
from fastauth.conf import BaseFastAuthSettings
from fastauth.transports.bearer import BearerTransport
from fastauth.transports.cookie import CookieTransport
from fastauth.strategies.jwt import JWTStrategy
from fastauth.providers.password import PasswordProvider
from fastauth.providers.oauth import create_oauth_provider
from httpx_oauth.clients.github import GitHubOAuth2
from fastapi import Depends, Request
from repositories import UserRepoDep, IdentityRepoDep, RoleRepoDep, PermRepoDep, SessionRepoDep
from fastauth import FastAuth

config = BaseFastAuthSettings()

class AuthService(UUIDUserMixin, BaseAuthService):
    pass


# Configure options for access token
# For example it must be in Header and stored as JWT
async def get_access_token_bundle():
    return TokenBundle(
        strategy=JWTStrategy(config),
        transport=BearerTransport(),
        lifetime=config.ACCESS_TOKEN_LIFETIME
    )

# Refresh token we set in cookies
# And store as JWT
async def get_refresh_token_bundle():
    return TokenBundle(
        strategy=JWTStrategy(config),
        transport=CookieTransport(config.COOKIE, cookie_name="refresh_token", max_age=config.REFRESH_TOKEN_LIFETIME),
        lifetime=config.REFRESH_TOKEN_LIFETIME
    )


async def get_auth_service(
        request: Request,
        user_repo: UserRepoDep,
        identity_repo: IdentityRepoDep,
        role_repo: RoleRepoDep,
        perm_repo: PermRepoDep,
        session_repo: SessionRepoDep,
        at_bundle: TokenBundle = Depends(get_access_token_bundle),
        rt_bundle: TokenBundle = Depends(get_refresh_token_bundle)
        ):

    return AuthService(
        request=request, # Current request
        config=config, # Config
        access_token_bundle=at_bundle, # access token bundle(JWT+Bearer)
        refresh_token_bundle=rt_bundle, # refresg token bundle (JWT+Cookie)
        providers=[
            PasswordProvider(config, user_repo), # Password provider
        ],
        user_repo=user_repo, # Manage user in db
        identity_repo=identity_repo, # Manage identities in db
        session_repo=session_repo, # Manage sessions in db
        role_repo=role_repo, # Manage roles
        permission_repo=perm_repo # Manage permissions
    )

# Pass dependency injected callable
security = FastAuth(config, service=get_auth_service)