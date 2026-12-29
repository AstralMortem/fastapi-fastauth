from typing import Annotated, Generic

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from .core.entities import PK

NewPassword = Annotated[str, Field(min_length=8, max_length=128)]


class BaseUserRead(BaseModel, Generic[PK]):
    model_config = ConfigDict(from_attributes=True)

    id: PK
    email: EmailStr


class BaseUserCreate(BaseModel):
    email: EmailStr
    password: NewPassword


class BaseUserUpdate(BaseModel):
    email: EmailStr | None = None
