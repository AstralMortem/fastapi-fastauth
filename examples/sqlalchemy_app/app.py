import uuid
from fastapi import Depends, FastAPI
from fastauth.exceptions import FastAuthError
from pydantic import BaseModel
from security import security, AuthService
import uvicorn

app = FastAPI()

# Register error handler
FastAuthError.register(app)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str

class LoginRequest(BaseModel):
    login: str
    password: str

class UserModel(BaseModel):
    id: uuid.UUID
    email: str



@app.post("/login", response_model=TokenResponse)
async def login(credentials:LoginRequest, service: AuthService = security.Service):
    return await service.login(credentials, provider="password")

@app.get("/current_user", response_model=UserModel)
async def me(user = Depends(security.current_user())):
    return user

@app.get("/protected-perm", dependencies=[Depends(security.require_permission("user:read"))])
async def protected():
    pass

@app.get("/protected-role", dependencies=[Depends(security.require_role("ADMIN"))])
async def admin_required():
    pass

@app.get("/login-required", dependencies=[Depends(security.authenticated)])
async def login_requrired():
    pass

if __name__ == "__main__":
    uvicorn.run(app)