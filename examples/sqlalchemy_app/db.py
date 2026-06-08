from typing import Annotated
from fastapi import Depends
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession


engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
sessionfactory = async_sessionmaker(engine, expire_on_commit=False)



async def get_session():
    async with sessionfactory() as session:
        try:
            yield session
            await session.commit()
        except Exception as e:
            await session.rollback()
            raise e
        finally:
            await session.close()


SessionDep = Annotated[AsyncSession, Depends(get_session)]