from db import SessionDep
from fastauth import AuthService, FastAuth, FastAuthSettings
from fastauth.transports.bearer import BearerTransport
from repositories import (
    IdentityRepository,
    PermissionRepository,
    RoleRepository,
    SessionRepository,
    UserRepository,
)

# In production leave SECRET_KEY out and set it as an environment variable
settings = FastAuthSettings(SECRET_KEY="change-me-to-a-long-random-secret-key")


async def get_auth_service(db: SessionDep):
    # Only settings and the user repository are required
    return AuthService(
        settings,
        UserRepository(db),
        sessions=SessionRepository(db),
        identities=IdentityRepository(db),
        roles=RoleRepository(db),
        permissions=PermissionRepository(db),
    )


security = FastAuth(settings, get_auth_service, BearerTransport())


# Send these tokens by email in a real application
@security.hooks.on_verification_requested
async def send_verification(user, token):
    print(f"Verification token for {user.email}: {token}")


@security.hooks.on_password_reset_requested
async def send_password_reset(user, token):
    print(f"Password reset token for {user.email}: {token}")
