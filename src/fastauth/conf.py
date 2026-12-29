from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings


class FastAuthSettings(BaseSettings):
    # Signs JWT tokens and the OAuth state
    SECRET_KEY: SecretStr = Field(min_length=32)
    JWT_ALGORITHM: Literal["HS256", "HS384", "HS512"] = "HS256"

    ACCESS_TOKEN_EXPIRE_SECONDS: int = 60 * 15
    REFRESH_TOKEN_EXPIRE_SECONDS: int = 60 * 60 * 24
    USE_REFRESH_TOKEN: bool = True
    # Refreshing does not prolong the session, users log in again after this time
    SESSION_EXPIRE_SECONDS: int = 60 * 60 * 24 * 30

    # Shown in the authenticator app
    TOTP_ISSUER: str = "FastAuth"

    USER_LOGIN_FIELD: str = "email"
    USER_PASSWORD_FIELD: str = "hashed_password"
    # Users with is_verified=False cannot log in
    REQUIRE_VERIFIED_USER: bool = False
    VERIFICATION_TOKEN_EXPIRE_SECONDS: int = 60 * 60 * 24
    RESET_TOKEN_EXPIRE_SECONDS: int = 60 * 60

    # Create a user on the first login with an unknown OAuth account
    AUTOREGISTER_USER: bool = False
    # Only enable if every OAuth provider you use verifies emails
    OAUTH_ASSOCIATE_BY_EMAIL: bool = False
    STATE_TOKEN_EXPIRE_SECONDS: int = 60 * 10

    COOKIE_ACCESS_TOKEN_NAME: str = "access_token"
    COOKIE_REFRESH_TOKEN_NAME: str = "refresh_token"
    COOKIE_PATH: str = "/"
    COOKIE_DOMAIN: str | None = None
    COOKIE_SECURE: bool = True  # set False to use cookies over plain HTTP
    COOKIE_HTTPONLY: bool = True
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
