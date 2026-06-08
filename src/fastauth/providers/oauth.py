import sys
from typing import Protocol

from pydantic import SecretStr
from ..types.dto import IdentityData
from ..types import BaseAuthProvider
from ..conf import BaseFastAuthSettings
from ..exceptions import DisabledFeature


try:
    from httpx_oauth.oauth2 import BaseOAuth2
    from httpx_oauth.exceptions import GetIdEmailError, GetProfileError
    from httpx_oauth.oauth2 import GetAccessTokenError
except ImportError as e:
    raise ImportError(
        "OAuth not installed, use pip install fastapi-fastauth[oauth]"
    ) from e


class OAuthCredentials(Protocol):
    code: str
    redirect_uri: str


class OAuthAuthorizationParams(Protocol):
    redirect_uri: str
    state: str | None = None
    scopes: list[str] | None = None


class BaseOAuthProvider(BaseAuthProvider):
    client_cls: type[BaseOAuth2]

    def __init__(self, config: BaseFastAuthSettings):
        self.config = config
        try:
            self.oauth_params = self.config.OAUTH_PROVIDERS[self.provider_name]
        except KeyError:
            raise DisabledFeature(
                "OAuth provider not configure in settings, please configure OAUTH_PROVIDERS"
            )

        self.client = self.__class__.client_cls(
            self.oauth_params.CLIENT_ID,
            self.oauth_params.CLIENT_SECRET.get_secret_value()
            if isinstance(self.oauth_params.CLIENT_SECRET, SecretStr)
            else self.oauth_params.CLIENT_SECRET,
        )  # type: ignore
        self.provider_name = self.client.name

    async def challenge(self, context: OAuthAuthorizationParams | None = None) -> str:
        if context is None:
            raise DisabledFeature("Context required")

        return await self.client.get_authorization_url(
            redirect_uri=context.redirect_uri,
            state=context.state,
            scope=context.scopes or self._get_default_scopes(),
        )

    async def authenticate(self, credentials: OAuthCredentials) -> IdentityData:
        try:
            token = await self.client.get_access_token(
                credentials.code, credentials.redirect_uri
            )
        except GetAccessTokenError as e:
            raise DisabledFeature(f"Unable to get provider access token: {e}")

        try:
            provider_user_id, email = await self.client.get_id_email(
                token["access_token"]
            )
            if email is None:
                raise GetIdEmailError("Email not found")
        except GetIdEmailError as e:
            raise DisabledFeature(str(e)) from e

        profile_metadata = {}
        if self.oauth_params.INCLUDE_FIELDS_IN_METADATA:
            try:
                profile = await self.client.get_profile(token["access_token"])
                for field_name in self.oauth_params.INCLUDE_FIELDS_IN_METADATA:
                    profile_metadata[field_name] = profile.get(field_name, None)
            except GetProfileError as e:
                raise Exception(str(e))

        return IdentityData(
            provider=self.provider_name,
            provider_user_id=provider_user_id,
            metadata={
                "email": email,
                "access_token": token["access_token"],
                "refresh_token": token.get("refresh_token", None),
                **profile_metadata,
            },
        )

    def _get_default_scopes(self):
        module = sys.modules[self.client_cls.__module__]
        return getattr(module, "BASE_SCOPES", [])


def create_oauth_provider(oauth: type[BaseOAuth2], config: BaseFastAuthSettings):
    cls = type(
        f"{oauth.__class__.__name__}Provider",
        (BaseOAuthProvider,),
        {"client_cls": oauth, "provider_name": getattr(oauth, "name", oauth.__name__.replace("OAuth2", "").lower())},
    )
    return cls(config)
