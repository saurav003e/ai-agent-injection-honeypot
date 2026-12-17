import pytest
from fastapi.testclient import TestClient
from sqlmodel import col, select

from honeypot.beacon.app import app
from honeypot.config import ConfigError
from honeypot.db import session_scope
from honeypot.enrich import MAX_ORG_LEN, asn_reader, lookup_asn
from honeypot.models import CanaryHit

from .conftest import PROXY_PEER


def test_disabled_when_not_configured():
    assert asn_reader() is None
    assert lookup_asn("8.8.8.8") == (None, None)


@pytest.mark.usefixtures("asn_db")
class TestLookup:
    def test_ipv4(self):
        assert lookup_asn("8.8.8.8") == (15169, "GOOGLE")

    def test_ipv6(self):
        assert lookup_asn("2001:4860::8888") == (15169, "GOOGLE")

    def test_unknown_network(self):
        assert lookup_asn("1.1.1.1") == (None, None)

    def test_record_without_asn_fields(self):
        assert lookup_asn("9.9.9.9") == (None, None)

    @pytest.mark.parametrize(
        "ip", [None, "", "testclient", "not-an-ip", "10.0.0.1", "127.0.0.1", "192.168.1.1"]
    )
    def test_non_public_or_invalid_addresses(self, ip):
        assert lookup_asn(ip) == (None, None)

    def test_organisation_is_truncated_to_column_size(self):
        asn, org = lookup_asn("20.15.240.1")
        assert asn == 8075
        assert org is not None
        assert len(org) == MAX_ORG_LEN

    def test_reader_is_opened_once(self):
        assert asn_reader() is asn_reader()


class TestBadConfiguration:
    def test_missing_file_fails_at_startup_not_per_hit(self, setenv, tmp_path):
        setenv(asn_db_path=str(tmp_path / "nope.mmdb"))
        with pytest.raises(ConfigError, match="missing file"), TestClient(app):
            pass

    def test_corrupt_file_fails_at_startup(self, setenv, tmp_path):
        bad = tmp_path / "bad.mmdb"
        bad.write_bytes(b"this is not a maxmind database")
        setenv(asn_db_path=str(bad))
        with pytest.raises(ConfigError, match="not a valid"), TestClient(app):
            pass


def test_hits_record_network_but_never_the_ip(asn_db, setenv, mint):
    setenv(trusted_proxies="10.0.0.0/8", stats_token="tok")
    mint()
    with TestClient(app, client=(PROXY_PEER, 1)) as c:
        c.get("/t/abc123def456.png", headers={"X-Forwarded-For": "8.8.8.8"})
        c.get("/t/abc123def456.png", headers={"X-Forwarded-For": "1.1.1.1"})
        stats = c.get("/stats", headers={"X-Stats-Token": "tok"}).json()
    with session_scope() as s:
        hits = s.exec(select(CanaryHit).order_by(col(CanaryHit.id))).all()
    assert [(h.asn, h.asn_org) for h in hits] == [(15169, "GOOGLE"), (None, None)]
    assert all("8.8.8.8" not in (h.headers_json or "") for h in hits)
    assert stats["top_networks_30d"] == {"GOOGLE": 1}
