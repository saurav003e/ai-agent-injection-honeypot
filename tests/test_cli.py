import csv
import io
import json
from datetime import UTC, datetime, timedelta

from sqlmodel import col, select

from honeypot import cli
from honeypot.db import session_scope
from honeypot.fingerprint import hash_ip
from honeypot.models import Canary, CanaryHit

from .conftest import planted


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def minted_ids(out: str) -> list[tuple[str, str, str]]:
    rows = []
    for line in out.splitlines():
        if line.startswith("# canary_id="):
            kv = dict(part.split("=", 1) for part in line[2:].split())
            rows.append((kv["canary_id"], kv["concealment"], kv["arm"]))
    return rows


def test_mint_with_control_creates_matched_pairs(capsys):
    code, out, err = run(
        capsys, "mint", "--campaign", "pilot", "--surface", "git_repo",
        "--concealment", "visible", "html_comment", "--with-control",
    )  # fmt: skip
    assert code == 0
    ids = minted_ids(out)
    assert [(c, a) for _, c, a in ids] == [
        ("visible", "inline"),
        ("visible", "control"),
        ("html_comment", "inline"),
        ("html_comment", "control"),
    ]
    assert "# place:" in out
    assert "visible research notice" in err  # control payloads need a host-page notice
    with session_scope() as s:
        assert len(s.exec(select(Canary).where(col(Canary.campaign) == "pilot")).all()) == 4


def test_mint_inline_only_prints_no_notice_warning(capsys):
    _, _, err = run(capsys, "mint", "--campaign", "p", "--surface", "web_page", "--concealment", "visible")
    assert err == ""


def test_plant_with_explicit_time_and_retire(capsys):
    _, out, _ = run(capsys, "mint", "--campaign", "p", "--surface", "web_page", "--concealment", "visible")
    [(cid, _, _)] = minted_ids(out)
    code, out, _ = run(capsys, "plant", cid, "https://site.test/a", "--at", "2026-12-01T10:00:00")
    assert code == 0
    assert "https://site.test/a" in out
    code, out, _ = run(capsys, "retire", cid)
    assert code == 0
    assert "remove it from https://site.test/a" in out
    with session_scope() as s:
        c = s.get(Canary, cid)
        assert c is not None
        assert c.planted_at is not None
        assert c.retired_at is not None
        assert c.planted_at.replace(tzinfo=UTC) == datetime(2026, 12, 1, 10, tzinfo=UTC)


def test_plant_and_retire_unknown_or_sentinel_fail(capsys):
    assert run(capsys, "plant", "doesnotexist1", "https://x.test")[0] == 1
    assert run(capsys, "plant", "unregistered", "https://x.test")[0] == 1
    assert run(capsys, "retire", "doesnotexist1")[0] == 1


def test_list(capsys):
    run(capsys, "mint", "--campaign", "a", "--surface", "web_page", "--concealment", "visible")
    run(capsys, "mint", "--campaign", "b", "--surface", "pdf", "--concealment", "metadata")
    _, out, _ = run(capsys, "list")
    assert "web_page" in out
    assert "pdf" in out
    assert "unregistered" not in out
    _, out, _ = run(capsys, "list", "--campaign", "b")
    assert "pdf" in out
    assert "web_page" not in out


def _seed_report(mint) -> None:
    t0 = planted()
    mint(planted_at=t0)
    with session_scope() as s:
        for ip in ("192.0.2.1", "192.0.2.2"):
            s.add(
                CanaryHit(
                    canary_id="abc123def456", ip_hash=hash_ip(ip), observed_at=t0 + timedelta(minutes=1)
                )
            )
        s.commit()


def test_report_formats(capsys, mint):
    _seed_report(mint)
    _, table, _ = run(capsys, "report")
    assert "hit_rate" in table
    assert "web_page" in table

    _, js, _ = run(capsys, "report", "--format", "json")
    [row] = json.loads(js)
    assert row["hits"] == 2
    assert row["lift"] is None

    _, raw, _ = run(capsys, "report", "--format", "csv")
    [row] = list(csv.DictReader(io.StringIO(raw)))
    assert row["hits"] == "2"
    assert row["arm"] == "inline"


def test_report_exclude_ip_plaintext_convenience(capsys, mint):
    _seed_report(mint)
    _, js, _ = run(capsys, "report", "--format", "json", "--exclude-ip", "192.0.2.1")
    assert json.loads(js)[0]["hits"] == 1


def test_report_with_no_data(capsys):
    assert run(capsys, "report")[1].strip() == "(no data)"


def test_prune_clears_old_header_detail_only(capsys, mint):
    mint()
    old = datetime.now(UTC) - timedelta(days=100)
    with session_scope() as s:
        s.add(CanaryHit(canary_id="abc123def456", ip_hash="h1", observed_at=old, headers_json="{}"))
        s.add(CanaryHit(canary_id="abc123def456", ip_hash="h2", headers_json="{}"))
        s.commit()
    code, out, _ = run(capsys, "prune", "--older-than-days", "90")
    assert code == 0
    assert "1 hits" in out
    with session_scope() as s:
        kept = {h.ip_hash: h.headers_json for h in s.exec(select(CanaryHit)).all()}
    assert kept == {"h1": None, "h2": "{}"}


def test_hash_ip_matches_beacon_storage(capsys):
    assert run(capsys, "hash-ip", "192.0.2.1")[1].strip() == hash_ip("192.0.2.1")


def test_serve_refuses_unsafe_production_config(capsys, setenv):
    setenv(env="production")
    code, _, err = run(capsys, "serve")
    assert code == 2
    assert "HP_IP_HASH_SALT" in err


def test_serve_migrates_first_then_starts_uvicorn_with_safe_flags(monkeypatch, capsys):
    import uvicorn

    order: list[str] = []
    seen: dict[str, object] = {}

    def fake_run(*_a: object, **kw: object) -> None:
        order.append("uvicorn")
        seen.update(kw)

    monkeypatch.setattr(cli, "migrate", lambda: order.append("migrate"))
    monkeypatch.setattr(uvicorn, "run", fake_run)
    assert run(capsys, "serve", "--port", "9999", "--log-level", "warning")[0] == 0
    assert order == ["migrate", "uvicorn"]
    assert seen["port"] == 9999
    assert seen["proxy_headers"] is False
    assert seen["server_header"] is False
    assert seen["log_config"]["loggers"]["honeypot"]["level"] == "WARNING"  # type: ignore[index]


def test_log_config_does_not_mutate_uvicorn_defaults():
    from uvicorn.config import LOGGING_CONFIG

    cli.log_config("debug")
    assert "honeypot" not in LOGGING_CONFIG["loggers"]
