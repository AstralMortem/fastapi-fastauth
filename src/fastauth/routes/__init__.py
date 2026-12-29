# get_oauth_router is in fastauth.routes.oauth, because it needs the oauth extra
from .account import (
    get_reset_password_router,
    get_signup_router,
    get_users_router,
    get_verification_router,
)
from .auth import get_auth_router
from .sessions import get_sessions_router
from .two_factor import get_two_factor_router

__all__ = [
    "get_auth_router",
    "get_reset_password_router",
    "get_sessions_router",
    "get_signup_router",
    "get_two_factor_router",
    "get_users_router",
    "get_verification_router",
]
