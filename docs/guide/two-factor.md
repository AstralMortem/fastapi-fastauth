# Two-Factor Login

Codes from Google Authenticator, 1Password and similar apps (TOTP).

```python
from fastauth.contrib.sqlalchemy.models import TwoFactorUserMixin
from fastauth.routes import get_two_factor_router

class User(TwoFactorUserMixin, BaseUUIDUserMixin, Base):
    ...

app.include_router(get_two_factor_router(security))
```

## Enable

1. `POST /auth/2fa/setup` returns `secret` and `uri`. Show the `uri` as a QR code.
2. `POST /auth/2fa/enable` with `{"code": "123456"}` proves that the app works and turns it on.

`POST /auth/2fa/disable` with a code turns it off.

## Login

Every login method now answers with status 401 and a token that is valid for 5 minutes:

```json
{"status_code": 401, "message": "Two-factor code required", "two_factor_token": "..."}
```

`POST /auth/2fa/login` with `{"token": "...", "code": "123456"}` returns the usual tokens.

## Good to know

- A code works once. After 5 wrong codes in a row, codes are rejected for 5 minutes.
- There are no recovery codes. If a user loses the phone, set `totp_enabled` to `False` yourself.
- The secret is stored unencrypted in `totp_secret`. Do not add it to your response schemas.
- If you call `TwoFactorService` yourself, catch `InvalidTwoFactorCode` and return a response. Otherwise the failed attempt is rolled back with the database session.
