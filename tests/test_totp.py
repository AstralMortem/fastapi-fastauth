import base64

import pytest

from fastauth.utils import totp

SECRET = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize(
    "time, code",  # RFC 6238 appendix B, last 6 digits
    [(59, "287082"), (1111111109, "081804"), (20000000000, "353130")],
)
def test_rfc_vectors(time, code):
    assert totp.code_at(SECRET, time // totp.PERIOD) == code


def test_find_counter():
    now = totp.current_counter()
    assert totp.find_counter(SECRET, totp.code_at(SECRET, now), 0) == now
    assert totp.find_counter(SECRET, totp.code_at(SECRET, now), now + 1) is None
    assert totp.find_counter(SECRET, totp.code_at(SECRET, now - 5), 0) is None
    assert totp.find_counter(SECRET, "ünïcod", 0) is None


def test_provisioning_uri():
    assert totp.provisioning_uri("ABC", "a@b.co", "My App") == (
        "otpauth://totp/My%20App%3Aa%40b.co?secret=ABC&issuer=My+App"
    )
