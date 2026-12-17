"""Alembic environment. Runs against HP_DATABASE_URL."""

from __future__ import annotations

from alembic import context
from sqlalchemy import Connection, text

from honeypot.db import get_engine
from honeypot.models import Canary  # importing the module registers every table

target_metadata = Canary.metadata  # the shared SQLModel metadata
PG_LOCK_ID = 0x48_6F_6E_65  # "Hone": serialises concurrent `honeypot migrate` runs on Postgres


def _migrate(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=connection.dialect.name == "sqlite",  # SQLite needs batch ALTERs
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()
    connection.commit()


def run() -> None:
    with get_engine().connect() as connection:
        if connection.dialect.name != "postgresql":
            _migrate(connection)
            return
        # Session-level lock, held across the commit and released only after it, so a second
        # migrator can never read the version table before the first one's changes land.
        connection.execute(text("SELECT pg_advisory_lock(:id)"), {"id": PG_LOCK_ID})  # pragma: no cover
        connection.commit()  # pragma: no cover - Postgres-only path, run by the Postgres CI job
        try:  # pragma: no cover
            _migrate(connection)
        finally:  # pragma: no cover
            connection.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": PG_LOCK_ID})
            connection.commit()


if context.is_offline_mode():  # pragma: no cover - offline SQL generation is not used
    msg = "offline mode is not supported; run `honeypot migrate`"
    raise SystemExit(msg)
run()
