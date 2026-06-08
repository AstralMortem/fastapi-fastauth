try:
    import sqlalchemy
except ImportError as e:
    raise ImportError(
        "To use sqlalchemy please run: pip install fastapi-fastauth[sqlalchemy]"
    )
