"""Database engine, sessions, and schema migrations.

Schema changes go through Alembic (``honeypot/migrations``). ``honeypot serve`` and every
CLI command run ``migrate()`` first, in a single process, before any server worker starts.
The web app itself never migrates: it only verifies the schema is current and refuses to
start otherwise, so several workers can never race to alter the database.
"""

from __future__ import annotations

from contextlib import contextmanager
from functools import lru_cache
from typing import TYPE_CHECKING

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, create_engine

from honeypot.config import get_settings
from honeypot.models import UNREGISTERED_CAMPAIGN, UNREGISTERED_ID, Canary, Concealment, SurfaceType

if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Generator

    from sqlalchemy.engine import Engine
    from sqlalchemy.pool import ConnectionPoolEntry

MIGRATIONS = "honeypot:migrations"


class SchemaNotCurrentError(RuntimeError):
    """The database is not at the latest migration."""


def _sqlite_pragmas(dbapi_conn: sqlite3.Connection, _record: ConnectionPoolEntry) -> None:
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")  # readers don't block the writer
    cur.execute("PRAGMA busy_timeout=5000")  # wait instead of failing under contention
    cur.execute("PRAGMA foreign_keys=ON")
    cur.close()


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Process-wide engine, built lazily from current settings."""
    url = get_settings().database_url
    if url.startswith("sqlite"):
        engine = create_engine(url, connect_args={"check_same_thread": False})
        event.listen(engine, "connect", _sqlite_pragmas)
        return engine
    return create_engine(url, pool_pre_ping=True)


def alembic_config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", MIGRATIONS)
    return cfg


def head_revision() -> str | None:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def current_revision() -> str | None:
    with get_engine().connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def assert_schema_current() -> None:
    current, head = current_revision(), head_revision()
    if current != head:
        msg = f"database schema is at {current or 'nothing'}, expected {head}. Run `honeypot migrate`."
        raise SchemaNotCurrentError(msg)


def ping() -> bool:
    """True when the database answers a trivial query."""
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - any failure means "not healthy"
        return False
    return True


def _ensure_sentinel() -> None:
    with session_scope() as s:
        if s.get(Canary, UNREGISTERED_ID) is not None:
            return
        s.add(
            Canary(
                canary_id=UNREGISTERED_ID,
                campaign=UNREGISTERED_CAMPAIGN,
                surface_type=SurfaceType.WEB_PAGE,
                concealment=Concealment.VISIBLE,
                notes="Sentinel: hits for canary ids that were never minted.",
            )
        )
        try:
            s.commit()
        except IntegrityError:  # another process created it first
            s.rollback()


def migrate() -> None:
    """Upgrade the schema to the latest revision and seed the sentinel row. Idempotent."""
    command.upgrade(alembic_config(), "head")
    _ensure_sentinel()


# Kept as the name every CLI command already calls.
init_db = migrate


@contextmanager
def session_scope() -> Generator[Session]:
    with Session(get_engine()) as session:
        yield session


def reset_engine() -> None:
    """Dispose the cached engine. Used by tests after changing env."""
    if get_engine.cache_info().currsize:
        get_engine().dispose()
    get_engine.cache_clear()
