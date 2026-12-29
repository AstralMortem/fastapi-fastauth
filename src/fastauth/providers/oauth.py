from dataclasses import dataclass

from ..core.exceptions import AuthenticationError
from ..core.identity import IdentityData

try:
    from httpx_oauth.exceptions import GetIdEmailError, GetProfileError
    from httpx_oauth.oauth2 import BaseOAuth2, GetAccessTokenError
except ImportError as e:
    raise ImportError(
        "OAuth not installed, use pip install fastapi-fastauth[oauth]"
    ) from e


@dataclass(slots=True)
class OAuthCredentials:
    code: str
    redirect_uri: str


class OAuthProvider:
    def __init__(
        self,
        client: BaseOAuth2,
        *,
        redirect_uri: str | None = None,
        include_fields: list[str] | None = None,
    ):
        """
        :param client: any httpx-oauth client, its name is used in the routes
        :param redirect_uri: built from the request url if not set
        :param include_fields: profile fields to store in the identity metadata
        """
        self.client = client
        self.provider_name = client.name
        self.redirect_uri = redirect_uri
        self._include_fields = include_fields or []

    async def get_authorization_url(
        self, redirect_uri: str, state: str, scopes: list[str] | None = None
    ) -> str:
        return await self.client.get_authorization_url(
            redirect_uri, state=state, scope=scopes
        )

    async def authenticate(self, credentials: OAuthCredentials) -> IdentityData:
        try:
            token = await self.client.get_access_token(
                credentials.code, credentials.redirect_uri
            )
            access_token = token["access_token"]
            provider_user_id, email = await self.client.get_id_email(access_token)
            profile = (
                await self.client.get_profile(access_token)
                if self._include_fields
                else {}
            )
        except (GetAccessTokenError, GetIdEmailError, GetProfileError) as e:
            raise AuthenticationError(f"{self.provider_name} login failed") from e

        if email is None:
            raise AuthenticationError(f"{self.provider_name} did not return an email")

        return IdentityData(
            provider=self.provider_name,
            provider_user_id=provider_user_id,
            meta_data={
                "email": email,
                "access_token": access_token,
                "refresh_token": token.get("refresh_token"),
                **{field: profile.get(field) for field in self._include_fields},
            },
        )
