import pytest
from fastauth.settings import FastAuthSettings


@pytest.fixture(scope="function", autouse=True)
def mock_settings():
    return FastAuthSettings(SECRET_KEY="test-secret-key-that-is-32-bytes-long")
