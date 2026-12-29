import uuid

from ..utils.time import is_expired, now_exp
from ..core.entities import PK, SessionT
from ..ports.repositories import SessionRepository
from ..core.exceptions import SessionRevoked
from typing import Generic


class SessionService(Generic[SessionT, PK]):
    def __init__(
        self, repo: SessionRepository[SessionT, PK], default_lifetime: int
    ) -> None:
        self._session_repo = repo
        self._default_lifetime = default_lifetime

    async def open(self, user_id: PK, lifetime: int | None = None):
        ttl = lifetime or self._default_lifetime
        now, exp = now_exp(ttl)
        return await self._session_repo.create(
            {
                "id": uuid.uuid4(),
                "user_id": user_id,
                "created_at": now,
                "expires_at": exp,
                "is_active": True,
            }
        )

    async def get(self, session_id: uuid.UUID) -> SessionT | None:
        return await self._session_repo.get(session_id)

    async def validate(self, session_id: uuid.UUID) -> SessionT:
        session = await self._session_repo.get(session_id)
        if session is None or not session.is_active or is_expired(session.expires_at):
            raise SessionRevoked()
        return session

    async def revoke(self, session_id: uuid.UUID) -> None:
        await self._session_repo.revoke(session_id)

    async def revoke_all(self, user_id: PK) -> None:
        sessions = await self._session_repo.list_for_user(user_id)
        for session in sessions:
            await self._session_repo.revoke(session.id)

    async def list_for_user(self, user_id: PK) -> list[SessionT]:
        return await self._session_repo.list_for_user(user_id)
