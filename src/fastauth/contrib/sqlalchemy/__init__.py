try:
    import sqlalchemy  # noqa: F401
except ImportError as e:
    raise ImportError(
        "To use sqlalchemy please run: pip install fastapi-fastauth[sqlalchemy]"
    ) from e
