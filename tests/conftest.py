from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlmodel import SQLModel

from honeypot import config, db, enrich
from honeypot.beacon import app as app_module
from honeypot.models import Canary, Concealment, DisclosureMode, SurfaceType

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

PROXY_PEER = "10.0.0.5"

# Set to a postgresql+psycopg:// URL to run the whole suite against Postgres.
TEST_DATABASE_URL = os.environ.get("HP_TEST_DATABASE_URL")
IS_SQLITE = TEST_DATABASE_URL is None or TEST_DATABASE_URL.startswith("sqlite")


def _refresh() -> None:
    config.get_settings.cache_clear()
    db.reset_engine()
    enrich.reset()


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch) -> Iterator[None]:
    for k, v in {
        "HP_ENV": "dev",
        "HP_DATABASE_URL": TEST_DATABASE_URL or f"sqlite:///{tmp_path / 'test.db'}",
        "HP_IP_HASH_SALT": "test-salt",
        "HP_BEACON_BASE_URL": "https://beacon.test",
        "HP_STATS_TOKEN": "",
        "HP_TRUSTED_PROXIES": "",
        "HP_RATE_LIMIT_PER_MINUTE": "10000",
        "HP_ASN_DB_PATH": "",
    }.items():
        monkeypatch.setenv(k, v)
    _refresh()
    app_module.limiter.reset()
    if TEST_DATABASE_URL:  # shared server: start every test from an empty database
        SQLModel.metadata.drop_all(db.get_engine())
        with db.get_engine().begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
    db.init_db()
    yield
    _refresh()
    app_module.limiter.reset()


@pytest.fixture
def setenv(monkeypatch) -> Callable[..., None]:
    def _set(**env: str) -> None:
        for k, v in env.items():
            monkeypatch.setenv(f"HP_{k.upper()}", v)
        config.get_settings.cache_clear()
        enrich.reset()

    return _set


@pytest.fixture
def client() -> Iterator[TestClient]:
    """A client connecting directly (peer is NOT a trusted proxy)."""
    with TestClient(app_module.app) as c:
        yield c


@pytest.fixture
def proxied_client(setenv) -> Iterator[TestClient]:
    """A client whose TCP peer is our own reverse proxy."""
    setenv(trusted_proxies="10.0.0.0/8")
    with TestClient(app_module.app, client=(PROXY_PEER, 40000)) as c:
        yield c


@pytest.fixture
def mint() -> Callable[..., Canary]:
    def _mint(
        cid: str = "abc123def456",
        *,
        surface: SurfaceType = SurfaceType.WEB_PAGE,
        concealment: Concealment = Concealment.VISIBLE,
        arm: DisclosureMode = DisclosureMode.INLINE,
        planted_at: datetime | None = None,
        campaign: str = "t",
    ) -> Canary:
        with db.session_scope() as s:
            c = Canary(
                canary_id=cid,
                campaign=campaign,
                surface_type=surface,
                concealment=concealment,
                disclosure_mode=arm,
                planted_at=planted_at,
            )
            s.add(c)
            s.commit()
            s.refresh(c)
            return c

    return _mint


def planted(minutes_ago: int = 60) -> datetime:
    from datetime import timedelta

    return datetime.now(UTC) - timedelta(minutes=minutes_ago)


@pytest.fixture
def asn_db(tmp_path, setenv) -> str:
    """A real .mmdb file (GeoLite2-ASN schema) with a few networks, configured for the app."""
    from mmdb_writer import MMDBWriter
    from netaddr import IPSet

    w = MMDBWriter(ip_version=6, database_type="GeoLite2-ASN", ipv4_compatible=True)
    w.insert_network(
        IPSet(["8.8.8.0/24", "2001:4860::/32"]),
        {"autonomous_system_number": 15169, "autonomous_system_organization": "GOOGLE"},
    )
    w.insert_network(
        IPSet(["20.15.240.0/20"]),
        {"autonomous_system_number": 8075, "autonomous_system_organization": "MICROSOFT-CORP " + "X" * 300},
    )
    w.insert_network(IPSet(["9.9.9.0/24"]), {"something_else": "no asn keys"})
    path = str(tmp_path / "asn.mmdb")
    w.to_db_file(path)
    setenv(asn_db_path=path)
    return path
