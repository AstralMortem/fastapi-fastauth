"""Time-based one-time passwords, RFC 6238 with the defaults of authenticator apps"""

import base64
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

PERIOD = 30


def generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def current_counter() -> int:
    return int(time.time()) // PERIOD


def code_at(secret: str, counter: int) -> str:
    digest = hmac.digest(base64.b32decode(secret), struct.pack(">Q", counter), "sha1")
    offset = digest[-1] & 0xF
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def find_counter(secret: str, code: str, after: int) -> int | None:
    """Counter of a valid code, None if it is wrong or not newer than `after`"""
    now = current_counter()
    for counter in (now - 1, now, now + 1):  # tolerate clock drift
        valid = hmac.compare_digest(code_at(secret, counter).encode(), code.encode())
        if valid and counter > after:
            return counter
    return None


def provisioning_uri(secret: str, account: str, issuer: str) -> str:
    """Show it as a QR code to add the account to an authenticator app"""
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?" + urlencode({"secret": secret, "issuer": issuer})
