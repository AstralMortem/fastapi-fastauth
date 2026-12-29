from datetime import datetime, timedelta, timezone


def now() -> datetime:
    return datetime.now(timezone.utc)


def now_exp(exp_seconds: int) -> tuple[datetime, datetime]:
    current = now()
    return current, current + timedelta(seconds=exp_seconds)


def is_expired(expires_at: datetime | None) -> bool:
    if expires_at is None:
        return False
    if expires_at.tzinfo is None:  # SQLite drops the timezone, values are stored in UTC
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= now()
