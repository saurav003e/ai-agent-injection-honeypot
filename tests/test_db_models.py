from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, func, select

from honeypot import db
from honeypot.models import Canary, Concealment, SurfaceType, as_utc

from .conftest import IS_SQLITE


def test_init_db_is_idempotent():
    db.init_db()
    db.init_db()
    with db.session_scope() as s:
        assert s.exec(select(func.count()).select_from(Canary)).one() == 1


def test_sentinel_race_is_tolerated(monkeypatch):
    """Two workers starting at once: the loser's IntegrityError must not crash startup."""
    with db.session_scope() as s:
        sentinel = s.get(Canary, "unregistered")
        assert sentinel is not None
        s.delete(sentinel)
        s.commit()

    def lose_the_race(self: Session) -> None:
        raise IntegrityError("INSERT", {}, Exception("duplicate key"))

    monkeypatch.setattr(Session, "commit", lose_the_race)
    db.init_db()  # must not raise


def test_non_sqlite_url_gets_pooled_engine_without_sqlite_args(monkeypatch, setenv):
    seen: dict[str, object] = {}

    def fake_create_engine(url: str, **kw: object) -> str:
        seen.update(url=url, **kw)
        return "engine"

    db.reset_engine()
    setenv(database_url="postgresql+psycopg://u:p@db/honeypot")
    monkeypatch.setattr(db, "create_engine", fake_create_engine)
    assert db.get_engine() == "engine"
    assert seen == {"url": "postgresql+psycopg://u:p@db/honeypot", "pool_pre_ping": True}
    db.get_engine.cache_clear()  # never call dispose() on the fake


@pytest.mark.skipif(not IS_SQLITE, reason="SQLite-only pragmas")
def test_sqlite_pragmas_are_applied():
    with db.get_engine().connect() as conn:
        assert conn.exec_driver_sql("PRAGMA journal_mode").scalar() == "wal"
        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert conn.exec_driver_sql("PRAGMA busy_timeout").scalar() == 5000


def test_timestamps_round_trip_as_utc():
    t = datetime(2026, 12, 17, 12, 0, tzinfo=timezone(timedelta(hours=4)))
    with db.session_scope() as s:
        s.add(
            Canary(
                canary_id="tz0000000001",
                campaign="c",
                surface_type=SurfaceType.WEB_PAGE,
                concealment=Concealment.VISIBLE,
                planted_at=t,
            )
        )
        s.commit()
    with db.session_scope() as s:
        c = s.get(Canary, "tz0000000001")
        assert c is not None
        # Exact equality, no as_utc() help: the column type itself must return aware UTC.
        assert c.planted_at == datetime(2026, 12, 17, 8, 0, tzinfo=UTC)
        assert c.planted_at is not None
        assert c.planted_at.tzinfo is UTC


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        (datetime(2026, 1, 1, 12), datetime(2026, 1, 1, 12, tzinfo=UTC)),  # noqa: DTZ001 - naive input is the case under test
        (datetime(2026, 1, 1, 16, tzinfo=timezone(timedelta(hours=4))), datetime(2026, 1, 1, 12, tzinfo=UTC)),
    ],
)
def test_as_utc(value, expected):
    assert as_utc(value) == expected


def test_cli_plant_with_offset_is_stored_correctly(capsys):
    """Regression: '--at ...+04:00' used to be stored four hours off on SQLite."""
    from honeypot import cli

    cli.main(["mint", "--campaign", "tz", "--surface", "web_page", "--concealment", "visible"])
    cid = capsys.readouterr().out.split("canary_id=")[1].split()[0]
    cli.main(["plant", cid, "https://x.test", "--at", "2026-12-01T10:00:00+04:00"])
    with db.session_scope() as s:
        c = s.get(Canary, cid)
        assert c is not None
        assert c.planted_at == datetime(2026, 12, 1, 6, 0, tzinfo=UTC)


def test_prune_cutoff_compares_correctly_across_timezones(capsys):
    """The prune cutoff is a bound parameter: it must go through the same UTC conversion."""
    from honeypot import cli
    from honeypot.models import CanaryHit

    with db.session_scope() as s:
        s.add(
            Canary(
                canary_id="pr0000000001",
                campaign="p",
                surface_type=SurfaceType.WEB_PAGE,
                concealment=Concealment.VISIBLE,
            )
        )
        dubai = timezone(timedelta(hours=4))
        # 91 days ago, but expressed in +04:00 wall time: must still be pruned at 90 days.
        s.add(
            CanaryHit(
                canary_id="pr0000000001",
                ip_hash="x",
                headers_json="{}",
                observed_at=datetime.now(dubai) - timedelta(days=91),
            )
        )
        s.commit()
    cli.main(["prune", "--older-than-days", "90"])
    assert "1 hits" in capsys.readouterr().out


def test_ping_reports_unreachable_database(setenv):
    assert db.ping() is True
    db.reset_engine()
    setenv(database_url="sqlite:////nonexistent-dir/x.db")
    assert db.ping() is False
