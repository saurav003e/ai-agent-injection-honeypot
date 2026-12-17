"""The migration history is the schema. These tests keep code and migrations in lockstep."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlalchemy.exc import StatementError
from sqlmodel import SQLModel

from honeypot import cli, db
from honeypot.beacon.app import app
from honeypot.models import Canary, Concealment, SurfaceType

from .conftest import IS_SQLITE


def test_models_match_migrations():
    """Fails when a model changes without a migration. Fix: write one (see README)."""
    with db.get_engine().connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"compare_type": True, "compare_server_default": True})
        diff = compare_metadata(ctx, SQLModel.metadata)
    assert diff == [], f"models and migrations disagree: {diff}"


def test_single_linear_history():
    from alembic.script import ScriptDirectory

    heads = ScriptDirectory.from_config(db.alembic_config()).get_heads()
    assert len(heads) == 1, f"multiple migration heads: {heads}"


def test_at_head_after_migrate():
    assert db.current_revision() == db.head_revision()
    db.assert_schema_current()


def test_migrate_is_idempotent():
    db.migrate()
    db.migrate()
    assert db.current_revision() == db.head_revision()


def test_full_downgrade_then_upgrade_round_trip():
    cfg = db.alembic_config()
    command.downgrade(cfg, "base")
    tables = set(inspect(db.get_engine()).get_table_names()) - {"alembic_version"}
    assert tables == set(), f"downgrade left tables behind: {tables}"
    assert db.current_revision() is None
    db.migrate()
    assert {"canary", "canary_hit"} <= set(inspect(db.get_engine()).get_table_names())


def test_app_refuses_to_start_on_unmigrated_database():
    command.downgrade(db.alembic_config(), "base")
    with pytest.raises(db.SchemaNotCurrentError, match="honeypot migrate"), TestClient(app):
        pass


def test_enums_are_stored_as_readable_values():
    with db.session_scope() as s:
        s.add(
            Canary(
                canary_id="enum00000001",
                campaign="c",
                surface_type=SurfaceType.MCP_SERVER,
                concealment=Concealment.TOOL_DESCRIPTION,
            )
        )
        s.commit()
    with db.get_engine().connect() as conn:
        row = conn.execute(
            text("SELECT surface_type, concealment, disclosure_mode FROM canary WHERE canary_id = :id"),
            {"id": "enum00000001"},
        ).one()
    assert tuple(row) == ("mcp_server", "tool_description", "inline")


def test_invalid_enum_strings_are_rejected():
    with db.session_scope() as s:
        s.add(
            Canary(
                canary_id="enum00000002",
                campaign="c",
                surface_type="not_a_surface",  # pyright: ignore[reportArgumentType]
                concealment=Concealment.VISIBLE,
            )
        )
        with pytest.raises(StatementError, match="not_a_surface"):
            s.commit()


class TestMigrateCommand:
    def test_check_passes_when_current(self, capsys):
        assert cli.main(["migrate", "--check"]) == 0
        assert "schema is current" in capsys.readouterr().out

    def test_check_fails_when_behind_and_migrate_fixes_it(self, capsys):
        command.downgrade(db.alembic_config(), "base")
        assert cli.main(["migrate", "--check"]) == 1
        assert "honeypot migrate" in capsys.readouterr().err
        assert cli.main(["migrate"]) == 0
        assert cli.main(["migrate", "--check"]) == 0


@pytest.mark.skipif(IS_SQLITE, reason="advisory locking is Postgres-only")
def test_concurrent_migrate_processes_do_not_race():
    """Two containers starting at once: both must succeed and the schema must end up correct."""
    command.downgrade(db.alembic_config(), "base")
    db.reset_engine()
    env = {**os.environ}
    procs = [
        subprocess.Popen(
            [sys.executable, "-m", "honeypot.cli", "migrate"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(4)
    ]
    results = [(*p.communicate(timeout=120), p.returncode) for p in procs]
    assert all(code == 0 for *_, code in results), results
    assert db.current_revision() == db.head_revision()
    test_models_match_migrations()
