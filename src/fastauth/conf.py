from typing import Literal

from pydantic import BaseModel, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class JWTSettings(BaseSettings):
    JWT_SECRET_KEY: SecretStr
    JWT_ALGORITHM: str = "HS256"
    ACCESS_LIFETIME: int = 60 * 15
    REFRESH_LIFETIME: int = 60 * 60 * 24


class RedisSettings(BaseSettings):  # only if redis strategy used
    model_config = SettingsConfigDict(env_prefix="REDIS_")

    TOKEN_MAX_AGE: int = 60 * 60 * 15
    KEY_PREFIX: str = "token:"


class CookieSettings(BaseSettings):
    # Without a prefix PATH would be read from the shell's $PATH
    model_config = SettingsConfigDict(env_prefix="COOKIE_")

    PATH: str = "/"
    DOMAIN: str | None = None
    MAX_AGE: int | None = None  # None = session cookie
    SECURE: bool = True
    HTTPONLY: bool = True
    SAMESITE: Literal["lax", "strict", "none"] = "lax"


class OAuthProviderSettings(BaseModel):
    CLIENT_ID: str
    CLIENT_SECRET: SecretStr
    REDIRECT_URI: str | None = None  # None = built from the request url
    INCLUDE_FIELDS: list[str] = []


class FastAuthSettings(BaseSettings):
    jwt: JWTSettings | None = None
    cookie: CookieSettings | None = None
    oauth: dict[str, OAuthProviderSettings] = {}

    AUTOREGISTER_USER: bool = False
    USER_LOGIN_FIELD: str = "email"
    USER_PASSWORD_FIELD: str = "hashed_password"
    STATE_TOKEN_LIFETIME: int = 60 * 10
