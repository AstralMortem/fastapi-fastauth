"""Run from this directory:

alembic upgrade head
python app.py
"""

import uuid

import uvicorn
from fastapi import FastAPI
from fastauth import FastAuthError
from fastauth.routes import (
    get_auth_router,
    get_reset_password_router,
    get_sessions_router,
    get_signup_router,
    get_users_router,
    get_verification_router,
)
from fastauth.schemas import BaseUserCreate, BaseUserRead, BaseUserUpdate
from security import security

app = FastAPI()

# Register error handler
FastAuthError.register(app)


class UserRead(BaseUserRead[uuid.UUID]):
    is_verified: bool


app.include_router(get_auth_router(security))
app.include_router(get_signup_router(security, BaseUserCreate, UserRead))
app.include_router(get_users_router(security, UserRead, BaseUserUpdate))
app.include_router(get_verification_router(security))
app.include_router(get_reset_password_router(security))
app.include_router(get_sessions_router(security))


@app.get("/admin")
async def admin(ctx=security.require_role("admin")):
    return {"user_id": ctx.principal.id}


if __name__ == "__main__":
    uvicorn.run(app)
