from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings


class OAuthProviderSetting(BaseSettings):
    CLIENT_ID: str
    CLIENT_SECRET: SecretStr
    INCLUDE_FIELDS_IN_METADATA: list[str] = Field(default_factory=list)


class CookieSettings(BaseSettings):
    MAX_AGE: int = 0
    PATH: str = "/"
    DOMAIN: str | None = None
    SECURE: bool = True
    HTTPONLY: bool = False
    SAMESITE: Literal["lax", "none", "strict"] = "lax"
    PARTIONED: bool = False


class BaseFastAuthSettings(BaseSettings):
    USER_LOGIN_FIELD_NAME: str = "email"
    USER_PASSWORD_FIELD_NAME: str = "hashed_password"
    AUTOREGISTER_USER: bool = False

    OAUTH_PROVIDERS: dict[str, OAuthProviderSetting] = Field(default_factory=dict)
    COOKIE: CookieSettings | None = Field(default_factory=CookieSettings)

    JWT_SECRET_KEY: SecretStr | None = None
    JWT_ALGORITHM: str = "HS256"

    ACCESS_TOKEN_LIFETIME: int = 60 * 15
    REFRESH_TOKEN_LIFETIME: int = 60 * 60 * 24
    REDIS_TOKEN_MAX_AGE: int = 60 * 60 * 15
