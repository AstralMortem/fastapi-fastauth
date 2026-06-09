from datetime import datetime, timedelta, timezone


def now() -> datetime:
    return datetime.now(timezone.utc)


def now_timestamp() -> int:
    return int(now())


def now_exp(exp_seconds: int) -> tuple[datetime, datetime]:
    now_datetime = now()
    exp = now_datetime + timedelta(seconds=exp_seconds)
    return now, exp
