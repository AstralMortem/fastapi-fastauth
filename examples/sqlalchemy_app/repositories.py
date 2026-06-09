from fastauth.contrib.sqlalchemy.repositories import (
    SAIdentityRepository,
    SAPermissionRepository,
    SARoleRepository,
    SASessionRepository,
    SAUserRepository,
)
from models import User, Session, Role, Permission, Identity
from db import SessionDep
from fastapi import Depends
from typing import Annotated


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


# Dependencies
async def get_identity_repo(session: SessionDep):
    return IdentityRepository(session)


async def get_user_repo(session: SessionDep):
    return UserRepository(session)


async def get_session_repo(session: SessionDep):
    return SessionRepository(session)


async def get_role_repo(session: SessionDep):
    return RoleRepository(session)


async def get_perm_repo(session: SessionDep):
    return PermissionRepository(session)


IdentityRepoDep = Annotated[IdentityRepository, Depends(get_identity_repo)]
UserRepoDep = Annotated[UserRepository, Depends(get_user_repo)]
SessionRepoDep = Annotated[SessionRepository, Depends(get_session_repo)]
RoleRepoDep = Annotated[RoleRepository, Depends(get_role_repo)]
PermRepoDep = Annotated[PermissionRepository, Depends(get_perm_repo)]
