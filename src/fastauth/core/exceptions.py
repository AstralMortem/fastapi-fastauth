from typing import Any, Self
from fastapi import FastAPI, Request, status as status
from fastapi.responses import JSONResponse


class FastAuthError(Exception):
    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    message: str | dict | None = None

    def __init__(
        self,
        message: str | dict | None = None,
        title: str | None = None,
        headers: dict[str, Any] | None = None,
    ):
        if title is None:
            self.title = self.__extract_title(self.status_code)
        else:
            self.title = title

        self.message = message or self.__class__.message
        self.headers = headers
        return super().__init__(f"[{self.status_code}] {self.title} \n{self.message}")

    def to_dict(self):
        return {
            "status_code": self.status_code,
            "title": self.title,
            "message": self.message,
        }

    def to_response(self):
        return JSONResponse(
            content=self.to_dict(), status_code=self.status_code, headers=self.headers
        )

    def __extract_title(self, code: int):
        for name, value in vars(status).items():
            if name.startswith("HTTP_") and value == code:
                res = name.replace("HTTP_", "").replace("_", " ").lower().title()
                if res[:3].isdigit():
                    res = res[3:].strip()  # remove digits
                return res
        return None

    @classmethod
    def register(cls, app: FastAPI):
        @app.exception_handler(cls)
        async def _(req: Request, exc: Self):
            return exc.to_response()


class AuthenticationError(FastAuthError):
    status_code = status.HTTP_401_UNAUTHORIZED
    message = "Authentication error"


class AuthorizationError(FastAuthError):
    status_code = status.HTTP_403_FORBIDDEN
    message = "Access denied"


class BadRequest(FastAuthError):
    status_code = status.HTTP_400_BAD_REQUEST


class NotFound(FastAuthError):
    status_code = status.HTTP_404_NOT_FOUND
    message = "Resource not exist"


class UserNotFound(NotFound):
    message = "User not found"


class IdentityNotFound(NotFound):
    message = "Identity not found"


class SessionRevoked(AuthenticationError):
    message = "Session expired or revoked"


class RefreshTokenReused(SessionRevoked):
    message = "Refresh token was already used, please log in again"


class TwoFactorRequired(AuthenticationError):
    message = "Two-factor code required"

    def __init__(self, token: str):
        super().__init__()
        self.token = token

    def to_dict(self):
        return {**super().to_dict(), "two_factor_token": self.token}


class InvalidTwoFactorCode(AuthenticationError):
    message = "Invalid two-factor code"


class TooManyRequests(FastAuthError):
    """Raise it from the before_login hook"""

    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    message = "Too many attempts, try again later"


class InvalidToken(AuthenticationError):
    message = "Invalid token"


class TokenExpired(InvalidToken):
    message = "Token expired"

    def __init__(self, message: str | None = None, payload: Any = None):
        super().__init__(message)
        self.payload = payload


class DisabledFeature(FastAuthError):
    status_code = status.HTTP_501_NOT_IMPLEMENTED

    def __init__(self, message: str):
        super().__init__(message, "Feature not implemented or disabled in Config")
