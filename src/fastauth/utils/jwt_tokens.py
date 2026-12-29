from pydantic import BaseModel, Field, ConfigDict
import uuid
from .time import now, now_exp
from datetime import datetime, timedelta


try:
    import jwt
except ImportError as e:
    raise ImportError(
        "To use jwt token, install: pip install fastapi-fastauth[jwt]"
    ) from e


class JWTToken(BaseModel):
    model_config = ConfigDict(extra="allow", from_attributes=True)

    sub: str
    jti: str = Field(default_factory=lambda: str(uuid.uuid4()))
    iat: datetime | None = Field(default_factory=now)
    exp: datetime | None = None
    iss: str | None = None
    aud: list[str] | str | None = None

    def encode(
        self, secret: str, lifetime: int | None = None, algorithm: str = "HS256", **kw
    ):
        if lifetime is not None:
            if self.iat is not None:
                self.exp = self.iat + timedelta(seconds=lifetime)
            else:
                self.iat, self.exp = now_exp(lifetime)

        return jwt.encode(
            self.model_dump(exclude_none=True),
            key=secret,
            algorithm=algorithm,
            **kw,
        )

    @classmethod
    def decode(cls, token: str, secret: str, algorithm: str = "HS256", **kw):
        raw = jwt.decode(token, secret, [algorithm], **kw)
        return cls.model_validate(raw)
