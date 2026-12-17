import ipaddress

import pytest

from honeypot import config
from honeypot.fingerprint import classify_user_agent, client_ip, hash_ip, ip_version, is_trusted

TRUSTED = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("127.0.0.1/32")]


def test_hash_is_stable_keyed_and_opaque(setenv):
    h = hash_ip("203.0.113.9")
    assert h == hash_ip("203.0.113.9")
    assert h != hash_ip("203.0.113.10")
    assert len(h) == 32
    assert "203.0.113.9" not in h
    setenv(ip_hash_salt="another-salt")
    assert hash_ip("203.0.113.9") != h


def test_hash_handles_missing_ip():
    assert len(hash_ip(None)) == 32


def test_ip_version():
    assert ip_version("203.0.113.9") == 4
    assert ip_version("2001:db8::1") == 6
    assert ip_version("not-an-ip") == 0
    assert ip_version(None) == 0


def test_is_trusted():
    assert is_trusted("10.1.2.3", TRUSTED)
    assert not is_trusted("8.8.8.8", TRUSTED)
    assert not is_trusted("testclient", TRUSTED)
    assert not is_trusted(None, TRUSTED)


class TestClientIp:
    def test_untrusted_peer_ignores_forwarding_headers(self):
        h = {"x-forwarded-for": "6.6.6.6", "x-real-ip": "7.7.7.7"}
        assert client_ip(h, "203.0.113.1", TRUSTED) == "203.0.113.1"

    def test_no_trusted_proxies_configured_means_never_trust(self):
        assert client_ip({"x-forwarded-for": "6.6.6.6"}, "10.0.0.5", []) == "10.0.0.5"

    def test_trusted_peer_uses_rightmost_untrusted_hop(self):
        # Client forged "6.6.6.6"; our proxy appended the real address 203.0.113.7.
        h = {"x-forwarded-for": "6.6.6.6, 203.0.113.7"}
        assert client_ip(h, "10.0.0.5", TRUSTED) == "203.0.113.7"

    def test_skips_our_own_proxy_chain(self):
        h = {"x-forwarded-for": "203.0.113.7, 10.0.0.9, 127.0.0.1"}
        assert client_ip(h, "10.0.0.5", TRUSTED) == "203.0.113.7"

    def test_malformed_hop_stops_the_walk(self):
        h = {"x-forwarded-for": "203.0.113.7, garbage, 10.0.0.9"}
        assert client_ip(h, "10.0.0.5", TRUSTED) == "10.0.0.5"

    def test_falls_back_to_x_real_ip_then_peer(self):
        assert client_ip({"x-real-ip": "203.0.113.8"}, "10.0.0.5", TRUSTED) == "203.0.113.8"
        assert client_ip({"x-real-ip": "junk"}, "10.0.0.5", TRUSTED) == "10.0.0.5"
        assert client_ip({}, "10.0.0.5", TRUSTED) == "10.0.0.5"

    def test_ipv6_hops(self):
        h = {"x-forwarded-for": "[2001:DB8:0::7]"}
        ip = client_ip(h, "10.0.0.5", TRUSTED)
        assert ip == "2001:db8::7"
        assert ip_version(ip) == 6


@pytest.mark.parametrize(
    ("ua", "expected"),
    [
        ("Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)", (True, "openai")),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0)",
            (True, "anthropic"),
        ),
        ("python-httpx/0.27", (True, "generic-script")),
        ("curl/8.5.0", (True, "generic-script")),
        ("Mozilla/5.0 HeadlessChrome/120.0", (True, "headless-browser")),
        ("SomeNewCrawler/2.0", (True, "unknown-bot")),
        ("FooBot/1.0", (True, "unknown-bot")),
        ("weird-client", (True, "unknown-nonbrowser")),
        (None, (True, None)),
        ("", (True, None)),
    ],
)
def test_classify_user_agent(ua, expected):
    assert classify_user_agent(ua) == expected


def test_real_browser_is_not_flagged():
    ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
    assert classify_user_agent(ua) == (False, None)


def test_settings_cache_is_respected():
    assert config.get_settings() is config.get_settings()


@pytest.mark.parametrize(
    ("peer", "headers", "trusted", "expected"),
    [
        ("172.18.0.3", {"x-forwarded-for": "203.0.113.1"}, [], True),  # docker network proxy, not trusted
        ("127.0.0.1", {"x-forwarded-for": "203.0.113.1"}, [], True),  # local proxy, not trusted
        ("10.0.0.5", {"x-forwarded-for": "203.0.113.1"}, TRUSTED, False),  # configured correctly
        ("8.8.8.8", {"x-forwarded-for": "6.6.6.6"}, [], False),  # public client forging a header
        ("172.18.0.3", {}, [], False),  # private peer, no forwarding: a direct local client
        ("testclient", {"x-forwarded-for": "1.1.1.1"}, [], False),  # not an IP at all
    ],
)
def test_looks_like_untrusted_proxy(peer, headers, trusted, expected):
    from honeypot.fingerprint import looks_like_untrusted_proxy

    assert looks_like_untrusted_proxy(headers, peer, trusted) is expected
