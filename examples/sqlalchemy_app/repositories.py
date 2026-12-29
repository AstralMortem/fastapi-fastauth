from fastauth.contrib.sqlalchemy.repositories import (
    SAIdentityRepository,
    SAPermissionRepository,
    SARoleRepository,
    SASessionRepository,
    SAUserRepository,
)
from models import Identity, Permission, Role, Session, User


class IdentityRepository(SAIdentityRepository):
    model = Identity


class UserRepository(SAUserRepository):
    model = User


class SessionRepository(SASessionRepository):
    model = Session


class RoleRepository(SARoleRepository):
    model = Role
    user_model = User


class PermissionRepository(SAPermissionRepository):
    model = Permission
    user_model = User
    role_model = Role
