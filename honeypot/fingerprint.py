"""De-identification, client-IP resolution, and crude automation triage."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from typing import TYPE_CHECKING

from honeypot.config import get_settings

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from honeypot.config import IPNetwork

# Substring -> agent family. A user agent is a claim, not evidence: triage only.
AGENT_UA_PATTERNS: tuple[tuple[str, str], ...] = (
    ("gptbot", "openai"),
    ("oai-searchbot", "openai"),
    ("chatgpt-user", "openai"),
    ("claudebot", "anthropic"),
    ("claude-user", "anthropic"),
    ("claude-searchbot", "anthropic"),
    ("anthropic-ai", "anthropic"),
    ("perplexitybot", "perplexity"),
    ("perplexity-user", "perplexity"),
    ("google-extended", "google"),
    ("googleagent", "google"),
    ("gemini", "google"),
    ("bytespider", "bytedance"),
    ("meta-externalagent", "meta"),
    ("meta-externalfetcher", "meta"),
    ("amazonbot", "amazon"),
    ("applebot", "apple"),
    ("mistralai-user", "mistral"),
    ("cohere-ai", "cohere"),
    ("youbot", "you"),
    ("diffbot", "diffbot"),
    ("python-requests", "generic-script"),
    ("python-httpx", "generic-script"),
    ("python-urllib", "generic-script"),
    ("aiohttp", "generic-script"),
    ("curl/", "generic-script"),
    ("wget/", "generic-script"),
    ("node-fetch", "generic-script"),
    ("undici", "generic-script"),
    ("axios", "generic-script"),
    ("go-http-client", "generic-script"),
    ("playwright", "headless-browser"),
    ("puppeteer", "headless-browser"),
    ("headlesschrome", "headless-browser"),
    ("selenium", "headless-browser"),
)

_BROWSERISH = re.compile(r"mozilla/5\.0.*(chrome|safari|firefox|edg)/", re.IGNORECASE)
_BOTISH = re.compile(r"bot\b|crawler|spider|scraper", re.IGNORECASE)


def hash_ip(ip: str | None) -> str:
    """Keyed HMAC-SHA256 of the client IP, truncated to 128 bits. Raw IPs are never stored."""
    key = get_settings().ip_hash_salt.encode()
    return hmac.new(key, (ip or "").encode(), hashlib.sha256).hexdigest()[:32]


def ip_version(ip: str | None) -> int:
    try:
        return ipaddress.ip_address(ip or "").version
    except ValueError:
        return 0


def _parse_ip(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def is_trusted(peer: str | None, trusted: Sequence[IPNetwork]) -> bool:
    addr = _parse_ip(peer)
    return addr is not None and any(addr in net for net in trusted)


def client_ip(headers: Mapping[str, str], peer: str | None, trusted: Sequence[IPNetwork] = ()) -> str | None:
    """Resolve the real client IP.

    Forwarding headers are attacker-controlled unless the TCP peer is a proxy we run.
    So: if the peer is untrusted, the peer *is* the client. If it is trusted, walk
    X-Forwarded-For right-to-left and return the first hop that is not one of our
    own proxies. Taking the leftmost entry (a common mistake) lets anyone forge it.
    """
    if not is_trusted(peer, trusted):
        return peer

    hops = [h.strip() for h in headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        addr = _parse_ip(hop)
        if addr is None:
            break  # malformed chain: stop rather than trust anything to its left
        if not any(addr in net for net in trusted):
            return str(addr)  # normalised: no brackets, canonical IPv6 form
    real = _parse_ip(headers.get("x-real-ip"))
    return str(real) if real is not None else peer


def looks_like_untrusted_proxy(
    headers: Mapping[str, str], peer: str | None, trusted: Sequence[IPNetwork]
) -> bool:
    """True when a private/loopback peer sends forwarding headers we were not told to trust.

    That is the signature of a reverse proxy missing from HP_TRUSTED_PROXIES: every hit
    would then be attributed to the proxy, collapsing all sources into one.
    """
    addr = _parse_ip(peer)
    if addr is None or is_trusted(peer, trusted):
        return False
    return (addr.is_private or addr.is_loopback) and "x-forwarded-for" in headers


def classify_user_agent(ua: str | None) -> tuple[bool, str | None]:
    """Return (looks_automated, agent_family).

    A declared agent UA is the strongest free signal. Its absence means little:
    many agent frameworks send a browser-shaped default.
    """
    if not ua:
        return True, None

    low = ua.lower()
    for needle, family in AGENT_UA_PATTERNS:
        if needle in low:
            return True, family

    if _BOTISH.search(low):
        return True, "unknown-bot"

    if _BROWSERISH.search(low):
        return False, None

    return True, "unknown-nonbrowser"
