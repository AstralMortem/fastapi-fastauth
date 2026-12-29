import uuid
from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel

from ..core.context import SecurityContext
from ..fastauth import FastAuth
from ..services.auth import AuthService


class SessionRead(BaseModel):
    id: uuid.UUID
    created_at: datetime
    expires_at: datetime | None
    current: bool


def get_sessions_router(
    security: FastAuth, *, prefix: str = "/auth/sessions", tags: list[str] | None = None
):
    router = APIRouter(prefix=prefix, tags=tags or ["Sessions"])

    @router.get("", response_model=list[SessionRead])
    async def list_sessions(
        ctx: SecurityContext = security.authenticated(),
        service: AuthService = security.Service,
    ):
        return [
            SessionRead(
                id=s.id,
                created_at=s.created_at,
                expires_at=s.expires_at,
                current=s.id == ctx.session_id,
            )
            for s in await service.list_sessions(ctx.principal.id)
        ]

    @router.delete("", status_code=204)
    async def log_out_everywhere(
        ctx: SecurityContext = security.authenticated(),
        service: AuthService = security.Service,
    ):
        await service.revoke_all_sessions(ctx.principal.id)
        return await security.logout_response()

    @router.delete("/{session_id}", status_code=204)
    async def revoke_session(
        session_id: uuid.UUID,
        ctx: SecurityContext = security.authenticated(),
        service: AuthService = security.Service,
    ) -> None:
        await service.revoke_session(ctx.principal.id, session_id)

    return router
