from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pwdlib.hashers.bcrypt import BcryptHasher

from fastauth.core.exceptions import AuthenticationError
from fastauth.providers.password import PasswordProvider
from fastauth.utils.passwords import default_hasher


def login(user, password="pass"):
    users = AsyncMock()
    users.get_by_field.return_value = users.update.return_value = user
    credentials = SimpleNamespace(login="a@example.com", password=password)
    return users, PasswordProvider(users).authenticate(credentials)


@pytest.mark.asyncio
async def test_argon2():
    user = SimpleNamespace(id=1, hashed_password=default_hasher.hash("pass"))
    users, result = login(user)
    assert (await result).user_id == 1
    users.update.assert_not_awaited()


@pytest.mark.asyncio
async def test_bcrypt_is_upgraded_to_argon2():
    user = SimpleNamespace(id=1, hashed_password=BcryptHasher().hash("pass"))
    users, result = login(user)
    await result
    new_hash = users.update.await_args.args[1]["hashed_password"]
    assert new_hash.startswith("$argon2")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "user",
    [
        None,
        SimpleNamespace(id=1, hashed_password=None),  # OAuth only user
        SimpleNamespace(id=1, hashed_password="not a hash"),
        SimpleNamespace(id=1, hashed_password=default_hasher.hash("other")),
    ],
)
async def test_same_error_for_every_failure(user):
    _, result = login(user, "__dummy__")
    with pytest.raises(AuthenticationError, match="Invalid credentials"):
        await result
