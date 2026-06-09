import uuid
from fastapi import Depends, FastAPI
from fastauth.core.exceptions import FastAuthError
from pydantic import BaseModel
from fastauth.integration.routers.auth_router import get_auth_router
import uvicorn
from security import security

app = FastAPI()

# Register error handler
FastAuthError.register(app)


class LoginRequest(BaseModel):
    login: str
    password: str

class TokenPair(BaseModel):
    access_token: str
    refresh_token: str | None = None

app.include_router(
    get_auth_router(
        security,
        LoginRequest,
        TokenPair
    )
)

if __name__ == "__main__":
    uvicorn.run(app)