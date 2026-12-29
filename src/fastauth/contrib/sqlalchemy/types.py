import uuid

from sqlalchemy import CHAR, TypeDecorator, Uuid


class GUID(TypeDecorator):
    """UUID stored like in fastauth v1: native on PostgreSQL, elsewhere CHAR(36).

    SQLAlchemy's own Uuid stores 32 characters without hyphens on SQLite and MySQL,
    so it does not find rows created by v1.
    """

    impl = CHAR(36)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(Uuid())
        return dialect.type_descriptor(CHAR(36))

    def process_bind_param(self, value, dialect):
        if value is None or dialect.name == "postgresql":
            return value
        return str(value)

    def process_result_value(self, value, dialect):
        if value is None or isinstance(value, uuid.UUID):
            return value
        return uuid.UUID(value)
