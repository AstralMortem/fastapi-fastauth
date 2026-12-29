from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock
import uuid
import pytest
from fastauth.services.session import SessionService
from fastauth.core.exceptions import SessionRevoked


@pytest.fixture
def repo():
    return AsyncMock()


@pytest.fixture
def service(repo):
    return SessionService(
        repo=repo,
        default_lifetime=3600,
    )


@pytest.mark.asyncio
async def test_open_session(repo, service):
    session = SimpleNamespace(id=uuid.uuid4())
    repo.create.return_value = session

    result = await service.open(user_id=123)

    assert result is session

    repo.create.assert_awaited_once()

    payload = repo.create.await_args.args[0]

    assert payload["user_id"] == 123
    assert payload["is_active"] is True
    assert isinstance(payload["id"], uuid.UUID)
    assert payload["created_at"] is not None
    assert payload["expires_at"] is not None


@pytest.mark.asyncio
async def test_get_session(repo, service):
    session = SimpleNamespace(id=uuid.uuid4())
    repo.get.return_value = session

    result = await service.get(session.id)

    assert result is session

    repo.get.assert_awaited_once_with(session.id)


@pytest.mark.asyncio
async def test_validate_active_session(repo, service):
    session = SimpleNamespace(
        id=uuid.uuid4(),
        is_active=True,
        expires_at=None,
    )

    repo.get.return_value = session

    result = await service.validate(session.id)

    assert result is session


@pytest.mark.asyncio
async def test_validate_missing_session(repo, service):
    repo.get.return_value = None

    with pytest.raises(SessionRevoked):
        await service.validate(uuid.uuid4())


@pytest.mark.asyncio
async def test_validate_inactive_session(repo, service):
    session = SimpleNamespace(
        id=uuid.uuid4(),
        is_active=False,
    )

    repo.get.return_value = session

    with pytest.raises(SessionRevoked):
        await service.validate(session.id)


@pytest.mark.asyncio
@pytest.mark.parametrize("tz", [timezone.utc, None])
async def test_validate_expired_session(repo, service, tz):
    expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    repo.get.return_value = SimpleNamespace(
        is_active=True, expires_at=expires_at.replace(tzinfo=tz)
    )

    with pytest.raises(SessionRevoked):
        await service.validate(uuid.uuid4())


@pytest.mark.asyncio
async def test_revoke_session(repo, service):
    session_id = uuid.uuid4()

    await service.revoke(session_id)

    repo.revoke.assert_awaited_once_with(session_id)


@pytest.mark.asyncio
async def test_revoke_all(repo, service):
    s1 = SimpleNamespace(id=uuid.uuid4())
    s2 = SimpleNamespace(id=uuid.uuid4())

    repo.list_for_user.return_value = [s1, s2]

    await service.revoke_all(123)

    repo.list_for_user.assert_awaited_once_with(123)

    assert repo.revoke.await_count == 2

    repo.revoke.assert_any_await(s1.id)
    repo.revoke.assert_any_await(s2.id)


@pytest.mark.asyncio
async def test_revoke_all_empty(repo, service):
    repo.list_for_user.return_value = []

    await service.revoke_all(123)

    repo.list_for_user.assert_awaited_once_with(123)
    repo.revoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_list_for_user(repo, service):
    sessions = [
        SimpleNamespace(id=uuid.uuid4()),
        SimpleNamespace(id=uuid.uuid4()),
    ]

    repo.list_for_user.return_value = sessions

    result = await service.list_for_user(123)

    assert result == sessions

    repo.list_for_user.assert_awaited_once_with(123)
