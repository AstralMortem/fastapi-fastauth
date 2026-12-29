# get_oauth_router is in fastauth.routes.oauth, because it needs the oauth extra
from .auth import get_auth_router

__all__ = ["get_auth_router"]
