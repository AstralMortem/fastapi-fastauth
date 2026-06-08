# tests/test_fastauth.py

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastauth.manager import FastAuth
from fastauth.exceptions import (
    AuthenticationError,
    AuthorizationError,
)


@pytest.fixture
def config():
    return SimpleNamespace()


@pytest.fixture
def service():
    svc = AsyncMock()

    svc.access_transport = AsyncMock()
    svc.access_transport.extract = AsyncMock()

    svc.get_security_context = AsyncMock()

    return svc


@pytest.fixture
def auth(config):
    return FastAuth(
        config=config,
        service=lambda: None,
    )


# ============================================================
# authenticated()
# ============================================================


@pytest.mark.asyncio
async def test_authenticated_success(auth, service):
    dep = auth.authenticated()

    request = AsyncMock()

    ctx = object()

    service.access_transport.extract.return_value = "token"
    service.get_security_context.return_value = ctx

    result = await dep(
        request=request,
        service=service,
    )

    assert result is ctx

    service.access_transport.extract.assert_awaited_once_with(request)

    service.get_security_context.assert_awaited_once_with("token")


@pytest.mark.asyncio
async def test_authenticated_missing_token(auth, service):
    dep = auth.authenticated()

    request = AsyncMock()

    service.access_transport.extract.return_value = None

    with pytest.raises(AuthenticationError):
        await dep(
            request=request,
            service=service,
        )

    service.get_security_context.assert_not_called()


@pytest.mark.asyncio
async def test_authenticated_empty_token(auth, service):
    dep = auth.authenticated()

    request = AsyncMock()

    service.access_transport.extract.return_value = ""

    with pytest.raises(AuthenticationError):
        await dep(
            request=request,
            service=service,
        )

    service.get_security_context.assert_not_called()


@pytest.mark.asyncio
async def test_authenticated_propagates_security_context_errors(
    auth,
    service,
):
    dep = auth.authenticated()

    request = AsyncMock()

    service.access_transport.extract.return_value = "token"

    service.get_security_context.side_effect = RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await dep(
            request=request,
            service=service,
        )


# ============================================================
# require_permission()
# ============================================================


@pytest.mark.asyncio
async def test_require_permission_exact_match(auth):
    dep = auth.require_permission("users.read")

    ctx = SimpleNamespace(
        permissions={"users.read"},
    )

    result = await dep(ctx)

    assert result is ctx


@pytest.mark.asyncio
async def test_require_permission_denied(auth):
    dep = auth.require_permission("users.delete")

    ctx = SimpleNamespace(
        permissions={"users.read"},
    )

    with pytest.raises(AuthorizationError):
        await dep(ctx)


@pytest.mark.asyncio
async def test_require_permission_with_matcher_success(auth):
    matcher = MagicMock()

    matcher.matches.side_effect = lambda current, required: current.startswith("users.")

    dep = auth.require_permission(
        "users.delete",
        matcher=matcher,
    )

    ctx = SimpleNamespace(
        permissions={
            "users.read",
        }
    )

    result = await dep(ctx)

    assert result is ctx


@pytest.mark.asyncio
async def test_require_permission_with_matcher_denied(auth):
    matcher = MagicMock()
    matcher.matches.return_value = False

    dep = auth.require_permission(
        "users.delete",
        matcher=matcher,
    )

    ctx = SimpleNamespace(
        permissions={
            "users.read",
        }
    )

    with pytest.raises(AuthorizationError):
        await dep(ctx)


@pytest.mark.asyncio
async def test_require_permission_matcher_short_circuit(auth):
    calls = []

    class Matcher:
        def matches(self, current, required):
            calls.append(current)
            return current == "perm2"

    dep = auth.require_permission(
        "target",
        Matcher(),
    )

    ctx = SimpleNamespace(
        permissions=[
            "perm1",
            "perm2",
            "perm3",
        ]
    )

    result = await dep(ctx)

    assert result is ctx

    assert calls == [
        "perm1",
        "perm2",
    ]


@pytest.mark.asyncio
async def test_require_permission_empty_permissions(auth):
    dep = auth.require_permission("users.read")

    ctx = SimpleNamespace(
        permissions=set(),
    )

    with pytest.raises(AuthorizationError):
        await dep(ctx)


@pytest.mark.asyncio
async def test_require_permission_falsey_matcher_bug(auth):
    class Matcher:
        def __bool__(self):
            return False

        def matches(self, current, required):
            return True

    dep = auth.require_permission(
        "users.read",
        Matcher(),
    )

    ctx = SimpleNamespace(
        permissions=set(),
    )

    # Documents current buggy behaviour.
    with pytest.raises(AuthorizationError):
        await dep(ctx)


# ============================================================
# require_role()
# ============================================================


@pytest.mark.asyncio
async def test_require_role_success(auth):
    dep = auth.require_role(
        "admin",
        "staff",
    )

    ctx = SimpleNamespace(
        roles=["user", "admin"],
    )

    result = await dep(ctx)

    assert result is ctx


@pytest.mark.asyncio
async def test_require_role_second_match_success(auth):
    dep = auth.require_role(
        "admin",
        "staff",
    )

    ctx = SimpleNamespace(
        roles=["staff"],
    )

    result = await dep(ctx)

    assert result is ctx


@pytest.mark.asyncio
async def test_require_role_denied(auth):
    dep = auth.require_role(
        "admin",
        "staff",
    )

    ctx = SimpleNamespace(
        roles=["user"],
    )

    with pytest.raises(AuthorizationError):
        await dep(ctx)


@pytest.mark.asyncio
async def test_require_role_empty_roles(auth):
    dep = auth.require_role(
        "admin",
    )

    ctx = SimpleNamespace(
        roles=[],
    )

    with pytest.raises(AuthorizationError):
        await dep(ctx)


@pytest.mark.asyncio
async def test_require_role_no_allowed_roles(auth):
    dep = auth.require_role()

    ctx = SimpleNamespace(
        roles=["admin"],
    )

    with pytest.raises(AuthorizationError):
        await dep(ctx)


# ============================================================
# require_policy()
# ============================================================


# @pytest.mark.asyncio
# async def test_require_policy_success(auth):
#     policy = AsyncMock()
#     policy.check.return_value = True

#     dep = auth.require_policy(policy)

#     ctx = SimpleNamespace(
#         principal="principal",
#     )

#     result = await dep(ctx)

#     assert result is ctx

#     policy.check.assert_awaited_once()


# @pytest.mark.asyncio
# async def test_require_policy_denied(auth):
#     policy = AsyncMock()
#     policy.check.return_value = False

#     dep = auth.require_policy(policy)

#     ctx = SimpleNamespace(
#         principal="principal",
#     )

#     with pytest.raises(AuthorizationError):
#         await dep(ctx)


# @pytest.mark.asyncio
# async def test_require_policy_receives_authorization_context(
#     auth,
# ):
#     captured = None

#     class Policy:
#         async def check(self, ctx: AuthorizationContext):
#             nonlocal captured
#             captured = ctx
#             return True

#     dep = auth.require_policy(Policy())

#     principal = object()

#     ctx = SimpleNamespace(
#         principal=principal,
#     )

#     await dep(ctx)

#     assert captured is not None
#     assert captured.principal is principal
#     assert captured.permission == ""


# @pytest.mark.asyncio
# async def test_require_policy_propagates_errors(auth):
#     policy = AsyncMock()

#     policy.check.side_effect = RuntimeError("policy exploded")

#     dep = auth.require_policy(policy)

#     ctx = SimpleNamespace(
#         principal="principal",
#     )

#     with pytest.raises(
#         RuntimeError,
#         match="policy exploded",
#     ):
#         await dep(ctx)
