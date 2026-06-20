from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from config import settings

log = structlog.get_logger()


class Base(DeclarativeBase):
    pass


engine: AsyncEngine = create_async_engine(
    settings.database_url,
    echo=settings.database_echo,
    pool_pre_ping=True,
    pool_size=settings.database_pool_size,
    max_overflow=settings.database_max_overflow,
)

SessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


@asynccontextmanager
async def async_session() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def check_database() -> tuple[bool, str]:
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True, "database reachable"
    except Exception as exc:
        log.warning(
            "database_check_failed", error=str(exc), error_type=type(exc).__name__
        )
        return False, f"{type(exc).__name__}: {exc}"


async def init_db() -> tuple[bool, str]:
    try:
        config = Config("alembic.ini")
        expected_revision = ScriptDirectory.from_config(config).get_current_head()
        async with engine.connect() as conn:
            current_revision = await conn.scalar(
                text("SELECT version_num FROM alembic_version LIMIT 1")
            )
        if current_revision != expected_revision:
            return (
                False,
                f"database revision {current_revision!r}; expected {expected_revision!r}",
            )
        return True, f"database schema at Alembic revision {current_revision}"
    except Exception as exc:
        log.error("database_init_failed", error=str(exc), error_type=type(exc).__name__)
        return False, f"{type(exc).__name__}: {exc}"


async def close_db() -> None:
    await engine.dispose()
