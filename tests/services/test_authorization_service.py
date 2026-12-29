# tests/test_authorization_service.py

from unittest.mock import AsyncMock
import uuid

import pytest

from fastauth.services.authorization import AuthorizationService
from fastauth.core.token import TokenPayload
from fastauth.core.context import Principal, SecurityContext


@pytest.fixture
def role_repo():
    return AsyncMock()


@pytest.fixture
def permission_repo():
    return AsyncMock()


@pytest.fixture
def service(role_repo, permission_repo):
    return AuthorizationService(
        role_repo=role_repo,
        permission_repo=permission_repo,
    )


@pytest.mark.asyncio
async def test_get_roles(service, role_repo):
    role_repo.roles_for.return_value = frozenset({"admin", "user"})

    result = await service.get_roles(1)

    assert result == frozenset({"admin", "user"})

    role_repo.roles_for.assert_awaited_once_with(1)


@pytest.mark.asyncio
async def test_get_permissions(service, permission_repo):
    permission_repo.permissions_for.return_value = frozenset(
        {"users.read", "users.write"}
    )

    result = await service.get_permissions(1)

    assert result == frozenset({"users.read", "users.write"})

    permission_repo.permissions_for.assert_awaited_once_with(1)


@pytest.mark.asyncio
async def test_build_security_context(
    service,
    role_repo,
    permission_repo,
):
    role_repo.roles_for.return_value = frozenset({"admin"})
    permission_repo.permissions_for.return_value = frozenset({"users.read"})

    session_id = uuid.uuid4()

    payload = TokenPayload(
        sub=1,
        scopes=["api.access"],
    )

    ctx = await service.build_security_context(
        payload,
        session_id=session_id,
    )

    assert ctx.principal.id == 1
    assert ctx.session_id == session_id
    assert ctx.roles == frozenset({"admin"})
    assert ctx.permissions == frozenset({"users.read", "api.access"})


@pytest.mark.asyncio
async def test_build_security_context_without_session(
    service,
    role_repo,
    permission_repo,
):
    role_repo.roles_for.return_value = frozenset()
    permission_repo.permissions_for.return_value = frozenset()

    payload = TokenPayload(
        sub=123,
        scopes=[],
    )

    ctx = await service.build_security_context(payload)

    assert ctx.principal.id == 123
    assert ctx.session_id is None
    assert ctx.roles == frozenset()
    assert ctx.permissions == frozenset()


def test_check_permission_exact_match(service):
    ctx = SecurityContext(
        principal=Principal(id=1),
        permissions=frozenset({"users.read", "users.write"}),
        roles=frozenset(),
        session_id=None,
    )

    assert (
        service.check_permission(
            ctx,
            "users.read",
        )
        is True
    )

    assert (
        service.check_permission(
            ctx,
            "users.delete",
        )
        is False
    )


def test_check_permission_with_matcher(service):
    class WildcardMatcher:
        def matches(
            self,
            existing: str,
            required: str,
        ) -> bool:
            if existing.endswith("*"):
                prefix = existing[:-1]
                return required.startswith(prefix)
            return existing == required

    ctx = SecurityContext(
        principal=Principal(id=1),
        permissions=frozenset({"users.*"}),
        roles=frozenset(),
        session_id=None,
    )

    matcher = WildcardMatcher()

    assert (
        service.check_permission(
            ctx,
            "users.read",
            matcher,
        )
        is True
    )

    assert (
        service.check_permission(
            ctx,
            "users.write",
            matcher,
        )
        is True
    )

    assert (
        service.check_permission(
            ctx,
            "orders.read",
            matcher,
        )
        is False
    )


def test_check_roles_match(service):
    ctx = SecurityContext(
        principal=Principal(id=1),
        permissions=frozenset(),
        roles=frozenset({"admin", "moderator"}),
        session_id=None,
    )

    assert (
        service.check_roles(
            ctx,
            "admin",
        )
        is True
    )

    assert (
        service.check_roles(
            ctx,
            "guest",
            "moderator",
        )
        is True
    )


def test_check_roles_no_match(service):
    ctx = SecurityContext(
        principal=Principal(id=1),
        permissions=frozenset(),
        roles=frozenset({"user"}),
        session_id=None,
    )

    assert (
        service.check_roles(
            ctx,
            "admin",
            "moderator",
        )
        is False
    )


@pytest.mark.asyncio
async def test_build_security_context_deduplicates_permissions(
    service,
    role_repo,
    permission_repo,
):
    role_repo.roles_for.return_value = frozenset()

    permission_repo.permissions_for.return_value = frozenset({"users.read"})

    payload = TokenPayload(
        sub=1,
        scopes=["users.read"],
    )

    ctx = await service.build_security_context(payload)

    assert ctx.permissions == frozenset({"users.read"})
