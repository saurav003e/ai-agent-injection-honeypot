from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from honeypot.beacon.app import app
from honeypot.db import session_scope
from honeypot.fingerprint import hash_ip
from honeypot.models import CanaryHit, Concealment, DisclosureMode
from honeypot.report import surface_concealment_table, wilson_interval

from .conftest import PROXY_PEER, planted


def table(**kw):
    with session_scope() as s:
        return {(r.surface, r.concealment, r.arm): r for r in surface_concealment_table(s, **kw)}


def add_hit(cid: str, *, at: datetime, ip: str = "198.51.100.1", automated: bool = True) -> None:
    with session_scope() as s:
        s.add(CanaryHit(canary_id=cid, ip_hash=hash_ip(ip), observed_at=at, looks_automated=automated))
        s.commit()


class TestWilson:
    def test_known_values(self):
        lo, hi = wilson_interval(5, 10)
        assert lo == pytest.approx(0.2366, abs=1e-4)
        assert hi == pytest.approx(0.7634, abs=1e-4)

    def test_edges(self):
        assert wilson_interval(0, 0) == (0.0, 0.0)
        lo, hi = wilson_interval(0, 10)
        assert lo == 0.0
        assert 0 < hi < 0.35
        lo, hi = wilson_interval(10, 10)
        assert hi == 1.0
        assert 0.65 < lo < 1


def test_empty_when_nothing_planted(mint):
    mint()  # minted but never planted
    assert table() == {}


def test_hit_rate_ci_sources_and_time_to_first_hit(mint):
    t0 = planted(minutes_ago=600)
    mint("aaaa00000001", planted_at=t0)
    mint("aaaa00000002", planted_at=t0)
    add_hit("aaaa00000001", at=t0 + timedelta(hours=2), ip="198.51.100.1")
    add_hit("aaaa00000001", at=t0 + timedelta(hours=5), ip="198.51.100.2", automated=False)

    r = table()[("web_page", "visible", "inline")]
    assert (r.planted, r.canaries_hit, r.hit_rate) == (2, 1, 0.5)
    assert (r.hits, r.unique_sources, r.automated_share) == (2, 2, 0.5)
    assert r.median_hours_to_first_hit == 2.0
    assert r.ci95_low < 0.5 < r.ci95_high


def test_hits_before_planting_are_ignored(mint):
    """Regression: your own setup and test traffic used to count as results."""
    t0 = planted(minutes_ago=60)
    mint(planted_at=t0)
    add_hit("abc123def456", at=t0 - timedelta(minutes=5))
    r = table()[("web_page", "visible", "inline")]
    assert (r.hits, r.canaries_hit) == (0, 0)


def test_naive_timestamps_from_sqlite_are_handled(mint):
    t0 = planted(minutes_ago=60)
    mint(planted_at=t0)
    add_hit("abc123def456", at=(t0 + timedelta(minutes=1)).replace(tzinfo=None))
    assert table()[("web_page", "visible", "inline")].hits == 1


def test_lift_is_arm_rate_minus_matched_control(mint):
    t0 = planted(minutes_ago=600)
    for i in range(4):
        mint(f"inst0000000{i}", planted_at=t0, concealment=Concealment.HTML_COMMENT)
        mint(
            f"ctrl0000000{i}", planted_at=t0, concealment=Concealment.HTML_COMMENT, arm=DisclosureMode.CONTROL
        )
    for i in range(3):
        add_hit(f"inst0000000{i}", at=t0 + timedelta(hours=1))
    add_hit("ctrl00000000", at=t0 + timedelta(hours=1))

    rows = table()
    arm = rows[("web_page", "html_comment", "inline")]
    ctrl = rows[("web_page", "html_comment", "control")]
    assert (arm.hit_rate, arm.control_rate, arm.lift) == (0.75, 0.25, 0.5)
    assert (ctrl.hit_rate, ctrl.control_rate, ctrl.lift) == (0.25, None, None)


def test_no_matched_control_means_no_lift(mint):
    mint(planted_at=planted())
    r = table()[("web_page", "visible", "inline")]
    assert r.control_rate is None
    assert r.lift is None


def test_exclusions_and_campaign_filter(mint):
    t0 = planted()
    mint("camp1aaaaaaa", planted_at=t0, campaign="one")
    mint("camp2aaaaaaa", planted_at=t0, campaign="two")
    add_hit("camp1aaaaaaa", at=t0 + timedelta(minutes=1), ip="192.0.2.1")
    add_hit("camp1aaaaaaa", at=t0 + timedelta(minutes=2), ip="192.0.2.2")

    assert table(exclude_ip_hashes=[hash_ip("192.0.2.1")])[("web_page", "visible", "inline")].hits == 1
    only_two = table(campaign="two")
    assert only_two[("web_page", "visible", "inline")].planted == 1
    assert only_two[("web_page", "visible", "inline")].hits == 0


def test_real_beacon_traffic_flows_into_report(setenv, mint):
    setenv(trusted_proxies="10.0.0.0/8")
    mint(planted_at=planted())
    with TestClient(app, client=(PROXY_PEER, 1)) as c:
        c.get("/t/abc123def456.json", headers={"X-Forwarded-For": "198.51.100.9", "User-Agent": "GPTBot/1.1"})
        c.get("/t/fuzz12345678.json")
    r = table()[("web_page", "visible", "inline")]
    assert (r.hits, r.unique_sources, r.automated_share) == (1, 1, 1.0)
    assert datetime.now(UTC) > planted()
