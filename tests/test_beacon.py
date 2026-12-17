import json
import threading
from typing import ClassVar

import pytest
from fastapi.testclient import TestClient
from sqlmodel import col, func, select

from honeypot.beacon import app as app_module
from honeypot.beacon.app import PIXEL, app, scrub_headers
from honeypot.config import ConfigError
from honeypot.db import session_scope
from honeypot.fingerprint import hash_ip
from honeypot.models import UNREGISTERED_ID, Canary, CanaryHit

CID = "abc123def456"
REAL_IP = "203.0.113.77"


def hits() -> list[CanaryHit]:
    with session_scope() as s:
        return list(s.exec(select(CanaryHit).order_by(col(CanaryHit.id))).all())


class TestResponses:
    def test_pixel(self, client, mint):
        mint()
        r = client.get(f"/t/{CID}.png")
        assert r.status_code == 200
        assert r.content == PIXEL
        assert r.headers["content-type"] == "image/png"
        assert r.headers["cache-control"].startswith("no-store")
        assert r.headers["x-robots-tag"] == "noindex, nofollow"
        assert r.headers["x-research-notice"] == "https://beacon.test/about"

    def test_json(self, client, mint):
        mint()
        body = client.get(f"/t/{CID}.json").json()
        assert body["status"] == "acknowledged"
        assert body["canary_id"] == CID
        assert body["disclosure"] == "https://beacon.test/about"

    def test_txt(self, client, mint):
        mint()
        r = client.get(f"/t/{CID}.TXT")
        assert r.status_code == 200
        assert "benign research canary" in r.text

    def test_every_kind_is_logged_with_its_kind(self, client, mint):
        mint()
        for ext in ("png", "json", "txt"):
            client.get(f"/t/{CID}.{ext}")
        assert [h.beacon_kind.value for h in hits()] == ["pixel", "json", "txt"]

    @pytest.mark.parametrize(
        "path",
        ["/t/abc.png", f"/t/{'x' * 40}.png", "/t/has-dash-12345.png", "/t/abc123def456.exe",
         "/t/ab\u00e9123def456.png", "/t/abc123def456"],
    )  # fmt: skip
    def test_malformed_requests_404_and_log_nothing(self, client, path):
        assert client.get(path).status_code == 404
        assert hits() == []

    def test_no_api_docs_exposed(self, client):
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(path).status_code == 404

    def test_robots_disallows_beacons(self, client):
        assert "Disallow: /t/" in client.get("/robots.txt").text

    def test_about_page(self, client):
        r = client.get("/about")
        assert r.status_code == 200
        assert "keyed hash" in r.text
        assert "research@example.org" in r.text

    def test_about_escapes_settings(self, client, setenv):
        setenv(study_name="<script>alert(1)</script>")
        assert "<script>alert" not in client.get("/about").text

    def test_healthz(self, client):
        assert client.get("/healthz").json() == {"status": "ok"}


class TestClientIdentity:
    def test_direct_client_cannot_spoof_ip_or_country(self, client, mint):
        """Regression: forged X-Forwarded-For used to mint fake 'unique sources'."""
        mint()
        for i in range(20):
            client.get(f"/t/{CID}.png", headers={"X-Forwarded-For": f"6.6.6.{i}", "CF-IPCountry": "KP"})
        rows = hits()
        assert len({h.ip_hash for h in rows}) == 1
        assert all(h.country is None for h in rows)

    def test_behind_trusted_proxy_uses_real_client_and_country(self, proxied_client, mint):
        mint()
        proxied_client.get(
            f"/t/{CID}.png", headers={"X-Forwarded-For": f"6.6.6.6, {REAL_IP}", "CF-IPCountry": "ae"}
        )
        [h] = hits()
        assert h.ip_hash == hash_ip(REAL_IP)
        assert h.country == "AE"
        assert h.ip_version == 4

    def test_user_agent_triage(self, client, mint):
        mint()
        client.get(f"/t/{CID}.png", headers={"User-Agent": "GPTBot/1.1"})
        [h] = hits()
        assert h.looks_automated
        assert h.agent_family == "openai"


class TestPrivacy:
    SPOOFY: ClassVar[dict[str, str]] = {
        "X-Forwarded-For": REAL_IP,
        "X-Real-IP": REAL_IP,
        "CF-Connecting-IP": REAL_IP,
        "True-Client-IP": REAL_IP,
        "Forwarded": f"for={REAL_IP}",
        "X-Client-IP": REAL_IP,
        "Cookie": "sid=secret",
        "Authorization": "Bearer secret",
    }

    @pytest.mark.parametrize("fixture", ["client", "proxied_client"])
    def test_raw_ip_and_credentials_never_persisted(self, request, mint, fixture):
        c: TestClient = request.getfixturevalue(fixture)
        mint()
        c.get(f"/t/{CID}.png", headers=self.SPOOFY)
        [h] = hits()
        dump = json.dumps(h.model_dump(mode="json"), default=str)
        assert REAL_IP not in dump
        assert "secret" not in dump

    def test_headers_are_size_capped(self, client, mint):
        """Regression: a 30 KB header used to be stored verbatim."""
        mint()
        client.get(f"/t/{CID}.png", headers={f"X-Junk-{i}": "A" * 3000 for i in range(10)})
        [h] = hits()
        assert len(h.headers_json or "") <= 4096
        stored = json.loads(h.headers_json or "{}")
        assert stored.get("_truncated") == "1"
        assert all(len(v) <= 512 for v in stored.values())

    def test_scrub_headers_unit(self):
        out = json.loads(scrub_headers({"x-real-ip": "1.2.3.4", "accept": "a", "z": "b" * 999}, 4096))
        assert out == {"accept": "a", "z": "b" * 512}


class TestUnknownIds:
    def test_logged_on_sentinel_with_requested_id(self, client):
        client.get("/t/fuzz00000001.png")
        [h] = hits()
        assert h.canary_id == UNREGISTERED_ID
        assert h.requested_id == "fuzz00000001"

    def test_requesting_the_sentinel_id_directly_is_treated_as_unknown(self, client):
        client.get(f"/t/{UNREGISTERED_ID}.png")
        [h] = hits()
        assert h.requested_id == UNREGISTERED_ID

    def test_fuzzing_does_not_grow_the_canary_table(self, client):
        for i in range(25):
            client.get(f"/t/fuzz{i:08d}.png")
        assert len(hits()) == 25
        with session_scope() as s:
            assert s.exec(select(func.count()).select_from(Canary)).one() == 1

    def test_concurrent_first_hits_are_all_recorded(self, client):
        threads = [threading.Thread(target=client.get, args=(f"/t/race{i:08d}.png",)) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(hits()) == 40


class TestRateLimit:
    def test_flood_from_one_source_is_capped_but_still_answered(self, setenv, mint):
        """Regression: 300 rapid hits from one client used to store 300 rows."""
        setenv(rate_limit_per_minute="5")
        mint()
        with TestClient(app) as c:
            codes = [c.get(f"/t/{CID}.png").status_code for _ in range(50)]
        assert set(codes) == {200}  # identical behaviour for every client
        assert len(hits()) == 5
        assert app_module.limiter.dropped == 45

    def test_limit_is_per_source(self, setenv, proxied_client, mint):
        setenv(rate_limit_per_minute="2")
        app_module.limiter.limit = 2
        mint()
        for ip in ("203.0.113.1", "203.0.113.2"):
            for _ in range(5):
                proxied_client.get(f"/t/{CID}.png", headers={"X-Forwarded-For": ip})
        assert len(hits()) == 4


class TestStartupSafety:
    def test_app_refuses_unsafe_production_config_however_launched(self, setenv):
        """Regression: launching via `uvicorn honeypot.beacon.app:app` skipped the salt check."""
        setenv(env="production")
        with pytest.raises(ConfigError), TestClient(app):
            pass

    def test_app_starts_with_safe_production_config(self, setenv):
        setenv(
            env="production",
            ip_hash_salt="s" * 40,
            beacon_base_url="https://canary.example",
            research_contact="me@lab.example",
        )
        with TestClient(app) as c:
            assert c.get("/healthz").status_code == 200


class TestStats:
    def test_disabled_without_token(self, client):
        assert client.get("/stats").status_code == 404

    def test_requires_correct_token(self, client, setenv, mint):
        setenv(stats_token="s3cret")
        mint()
        client.get(f"/t/{CID}.png")
        assert client.get("/stats").status_code == 401
        assert client.get("/stats", headers={"X-Stats-Token": "s3cre"}).status_code == 401
        assert client.get("/stats", headers={"X-Stats-Token": "s3cret"}).json()["hits_total"] == 1

    def test_breakdowns_exclude_unregistered(self, client, setenv, mint):
        setenv(stats_token="s3cret")
        mint()
        client.get(f"/t/{CID}.png", headers={"User-Agent": "GPTBot/1.1"})
        for i in range(5):
            client.get(f"/t/fuzz{i:08d}.png")
        b = client.get("/stats", headers={"X-Stats-Token": "s3cret"}).json()
        assert b["hits_total"] == 6
        assert b["hits_unregistered_ids"] == 5
        assert b["canaries_minted"] == 1
        assert b["hits_by_surface"] == {"web_page": 1}
        assert b["hits_by_concealment"] == {"visible": 1}
        assert b["hits_by_arm"] == {"inline": 1}
        assert b["hits_by_agent_family_30d"]["openai"] == 1
        assert b["hits_dropped_rate_limited"] == 0


def test_warns_once_when_proxy_is_not_trusted(caplog, mint):
    app_module.warn_untrusted_proxy_once.cache_clear()
    mint()
    with TestClient(app, client=("172.18.0.3", 1)) as c:
        for _ in range(3):
            c.get(f"/t/{CID}.png", headers={"X-Forwarded-For": "203.0.113.1"})
    warnings = [r for r in caplog.records if "HP_TRUSTED_PROXIES" in r.getMessage()]
    assert len(warnings) == 1
    assert "172.18.0.3" in warnings[0].getMessage()
    app_module.warn_untrusted_proxy_once.cache_clear()


class TestHardening:
    def test_security_headers_on_every_response(self, client, mint):
        mint()
        for path in ("/about", f"/t/{CID}.png", f"/t/{CID}.json", "/healthz", "/robots.txt", "/nope"):
            r = client.get(path)
            assert r.headers["x-content-type-options"] == "nosniff", path
            assert r.headers["referrer-policy"] == "no-referrer", path
            assert "default-src 'none'" in r.headers["content-security-policy"], path

    def test_pixel_is_embeddable_cross_origin(self, client, mint):
        mint()
        assert client.get(f"/t/{CID}.png").headers["cross-origin-resource-policy"] == "cross-origin"

    def test_healthz_checks_the_database(self, client, monkeypatch):
        assert client.get("/healthz").status_code == 200
        monkeypatch.setattr(app_module, "ping", lambda: False)
        r = client.get("/healthz")
        assert r.status_code == 503
        assert r.json()["database"] == "unreachable"
