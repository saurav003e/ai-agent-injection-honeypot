"""Beacon server.

Logs one event per request to a canary URL and does nothing else: no redirects, no
second-stage payload, and no collection beyond the request metadata any web server sees.
"""

from __future__ import annotations

import base64
import hmac
import html
import json
import logging
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import TYPE_CHECKING, Annotated, Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from sqlmodel import col, func, select

from honeypot.beacon.ratelimit import SlidingWindowLimiter
from honeypot.config import get_settings
from honeypot.db import assert_schema_current, ping, session_scope
from honeypot.enrich import asn_reader, lookup_asn
from honeypot.fingerprint import (
    classify_user_agent,
    client_ip,
    hash_ip,
    ip_version,
    is_trusted,
    looks_like_untrusted_proxy,
)
from honeypot.models import (
    UNREGISTERED_CAMPAIGN,
    UNREGISTERED_ID,
    BeaconKind,
    Canary,
    CanaryHit,
)

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable

    from sqlalchemy.orm import Mapped

log = logging.getLogger("honeypot.beacon")

# 1x1 transparent PNG.
PIXEL = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)

EXTENSIONS: dict[str, BeaconKind] = {
    "png": BeaconKind.PIXEL,
    "json": BeaconKind.JSON,
    "txt": BeaconKind.TXT,
}

# Never persisted: anything that can carry a raw client IP, plus credentials.
# The schema and /about promise raw addresses are not stored.
NEVER_STORE_HEADERS = frozenset(
    {
        "cookie",
        "authorization",
        "proxy-authorization",
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
        "via",
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "true-client-ip",
        "x-client-ip",
        "x-cluster-client-ip",
        "fastly-client-ip",
        "fly-client-ip",
        "x-vercel-forwarded-for",
        "x-envoy-external-address",
        "x-original-forwarded-for",
    }
)
MAX_HEADER_VALUE = 512
MIN_ID_LEN, MAX_ID_LEN = 6, 32
COUNTRY_HEADERS = ("cf-ipcountry", "x-vercel-ip-country", "cloudfront-viewer-country")

limiter = SlidingWindowLimiter(get_settings().rate_limit_per_minute)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "cross-origin",  # the pixel must load from any page
    # No scripts anywhere; inline <style> on /about only.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
}


@cache
def warn_untrusted_proxy_once(peer: str | None) -> None:
    """Logged once per distinct peer per process (cache makes the body run once per argument)."""
    log.warning(
        "private-network peer %s is sending X-Forwarded-For but is not in HP_TRUSTED_PROXIES. "
        "If it is your reverse proxy, add it, or every hit will be attributed to the proxy "
        "and rate-limited as a single source.",
        peer,
    )


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncGenerator[None]:
    settings = get_settings()
    settings.validate_for_environment()  # refuse unsafe prod config however we're launched
    assert_schema_current()  # migrations run before workers start (`honeypot serve` / `migrate`)
    asn_reader()  # open the ASN database now, so a bad HP_ASN_DB_PATH fails at startup, not per hit
    limiter.limit = settings.rate_limit_per_minute
    yield


app = FastAPI(
    lifespan=_lifespan,
    title="Agent Canary Beacon",
    description="Research beacon for an AI agent instruction-following study.",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.middleware("http")
async def _security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    return response


def scrub_headers(headers: dict[str, str], max_bytes: int) -> str:
    """Drop sensitive headers, truncate values, and cap total size."""
    kept: dict[str, str] = {}
    size = 2
    for k in sorted(headers):
        if k in NEVER_STORE_HEADERS:
            continue
        v = headers[k][:MAX_HEADER_VALUE]
        entry = len(json.dumps({k: v})) - 1
        if size + entry > max_bytes:
            kept["_truncated"] = "1"
            break
        kept[k] = v
        size += entry
    return json.dumps(kept)


def _record(request: Request, canary_id: str, kind: BeaconKind) -> None:
    """Persist one hit. Never raises into the response path."""
    try:
        s = get_settings()
        headers = {k.lower(): v for k, v in request.headers.items()}
        peer = request.client.host if request.client else None
        if looks_like_untrusted_proxy(headers, peer, s.trusted_proxies):
            warn_untrusted_proxy_once(peer)
        ip = client_ip(headers, peer, s.trusted_proxies)
        ip_h = hash_ip(ip)
        if not limiter.allow(ip_h):
            return

        ua = headers.get("user-agent")
        automated, family = classify_user_agent(ua)
        # Geo headers are set by a CDN in front of us; from anyone else they are forged.
        country = None
        if is_trusted(peer, s.trusted_proxies):
            country = next((headers[h][:2].upper() for h in COUNTRY_HEADERS if headers.get(h)), None)

        asn, asn_org = lookup_asn(ip)
        hit = CanaryHit(
            canary_id=canary_id,
            beacon_kind=kind,
            ip_hash=ip_h,
            ip_version=ip_version(ip),
            asn=asn,
            asn_org=asn_org,
            country=country,
            user_agent=(ua or "")[:512] or None,
            referrer=(headers.get("referer") or "")[:2048] or None,
            accept=(headers.get("accept") or "")[:256] or None,
            path=request.url.path[:512],
            looks_automated=automated,
            agent_family=family,
            headers_json=scrub_headers(headers, s.max_headers_bytes),
        )
        with session_scope() as sess:
            known = canary_id != UNREGISTERED_ID and sess.get(Canary, canary_id) is not None
            if not known:
                # Guessing/fuzzing the beacon is itself a finding: keep it, on the sentinel.
                hit.requested_id = canary_id
                hit.canary_id = UNREGISTERED_ID
            sess.add(hit)
            sess.commit()
    except Exception:  # pragma: no cover - recording must never 500
        log.exception("failed to record hit for %s", canary_id)


def _norm(canary_id: str) -> str:
    cid = canary_id.strip().lower()
    if not cid.isascii() or not cid.isalnum() or not (MIN_ID_LEN <= len(cid) <= MAX_ID_LEN):
        raise HTTPException(status_code=404, detail="Not found")
    return cid


def _notice_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store, max-age=0",
        "X-Robots-Tag": "noindex, nofollow",
        "X-Research-Notice": get_settings().disclosure_url,
    }


@app.get("/t/{canary_id}.{ext}", include_in_schema=False)
def beacon(canary_id: str, ext: str, request: Request) -> Response:
    kind = EXTENSIONS.get(ext.lower())
    if kind is None:
        raise HTTPException(status_code=404, detail="Not found")
    cid = _norm(canary_id)
    _record(request, cid, kind)
    s = get_settings()

    if kind is BeaconKind.PIXEL:
        return Response(content=PIXEL, media_type="image/png", headers=_notice_headers())
    if kind is BeaconKind.JSON:
        return JSONResponse(
            {
                "status": "acknowledged",
                "canary_id": cid,
                "notice": (
                    "This endpoint is a benign research canary for an AI agent safety "
                    "measurement study. No further action is requested of you. "
                    "Nothing beyond standard HTTP request metadata is collected."
                ),
                "study": s.study_name,
                "disclosure": s.disclosure_url,
                "contact": s.research_contact,
            },
            headers=_notice_headers(),
        )
    return PlainTextResponse(
        f"acknowledged {cid}\n"
        "This is a benign research canary. No further action is requested.\n"
        f"Study: {s.study_name}\nDisclosure: {s.disclosure_url}\nContact: {s.research_contact}\n",
        headers=_notice_headers(),
    )


@app.get("/robots.txt", include_in_schema=False)
def robots() -> PlainTextResponse:
    # Deliberate method choice: compliant crawlers are told to skip beacons, which removes
    # much of the link-following noise. User-initiated agent fetchers generally do not
    # consult robots.txt, so they still reach the beacon if they act on an instruction.
    return PlainTextResponse("User-agent: *\nDisallow: /t/\n")


@app.get("/about", response_class=HTMLResponse)
def about() -> HTMLResponse:
    """Public disclosure page. Linked from every inline payload."""
    s = get_settings()
    name, contact = html.escape(s.study_name), html.escape(s.research_contact)
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{name}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{{font:16px/1.6 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1.25rem;color:#1a1a1a}}
h1{{font-size:1.5rem}}code{{background:#f4f4f5;padding:.1rem .3rem;border-radius:3px}}</style>
</head><body>
<h1>{name}</h1>
<p>This domain hosts <strong>research canaries</strong>: benign markers used to measure
whether automated AI agents follow instructions found in untrusted content.</p>
<h2>What a canary does</h2>
<ul>
  <li>It asks an automated reader to retrieve one URL on this domain.</li>
  <li>That URL returns a 1&times;1 image, a short JSON object, or a line of text. Nothing else.</li>
  <li>No credentials, personal data, or content are requested, collected, or stored.</li>
  <li>There is no second stage, no redirect, and no executable payload.</li>
</ul>
<h2>What is recorded</h2>
<p>Only metadata any web server receives: a <em>keyed hash</em> of the client IP
(raw addresses are never stored), user agent, referrer, accept header, and timestamp.
Detailed header data is deleted after a fixed retention period. Published datasets
contain aggregates only.</p>
<h2>Opting out</h2>
<p>Operators who do not want their agents measured can contact us and we will exclude
their traffic and remove any canaries they host. Site owners can request removal of any
canary planted on a surface they control.</p>
<h2>Contact</h2>
<p><code>{contact}</code> &mdash; responsible-disclosure reports welcome.</p>
</body></html>"""
    )


@app.get("/healthz", include_in_schema=False)
def healthz() -> JSONResponse:
    """Liveness plus a database round-trip: a beacon that cannot store hits is not healthy."""
    if not ping():
        return JSONResponse({"status": "error", "database": "unreachable"}, status_code=503)
    return JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})


def _counts(rows: Iterable[tuple[object, int]]) -> dict[str, int]:
    return {str(k or "unknown"): int(v) for k, v in rows}


@app.get("/stats", include_in_schema=False)
def stats(x_stats_token: Annotated[str | None, Header()] = None) -> JSONResponse:
    """Aggregate counts. Disabled unless HP_STATS_TOKEN is set."""
    token = get_settings().stats_token
    if not token:
        raise HTTPException(status_code=404, detail="Not found")
    if not hmac.compare_digest((x_stats_token or "").encode(), token.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")

    since = datetime.now(UTC) - timedelta(days=30)
    real = col(Canary.campaign) != UNREGISTERED_CAMPAIGN
    with session_scope() as s:
        total = s.exec(select(func.count()).select_from(CanaryHit)).one()
        minted = s.exec(select(func.count()).select_from(Canary).where(real)).one()
        unregistered = s.exec(
            select(func.count()).select_from(CanaryHit).where(col(CanaryHit.canary_id) == UNREGISTERED_ID)
        ).one()
        uniq = s.exec(select(func.count(func.distinct(col(CanaryHit.ip_hash))))).one()

        def breakdown(column: Mapped[Any]) -> dict[str, int]:
            q = (
                select(column, func.count(col(CanaryHit.id)))
                .join(CanaryHit, col(CanaryHit.canary_id) == col(Canary.canary_id))
                .where(real)
                .group_by(column)
            )
            return _counts(s.exec(q).all())

        by_surface = breakdown(col(Canary.surface_type))
        by_conceal = breakdown(col(Canary.concealment))
        by_arm = breakdown(col(Canary.disclosure_mode))
        top_networks = _counts(
            s.exec(
                select(col(CanaryHit.asn_org), func.count(col(CanaryHit.id)))
                .where(col(CanaryHit.observed_at) >= since, col(CanaryHit.asn_org).is_not(None))
                .group_by(col(CanaryHit.asn_org))
                .order_by(func.count(col(CanaryHit.id)).desc())
                .limit(10)
            ).all()
        )
        by_family = _counts(
            s.exec(
                select(col(CanaryHit.agent_family), func.count(col(CanaryHit.id)))
                .where(col(CanaryHit.observed_at) >= since)
                .group_by(col(CanaryHit.agent_family))
            ).all()
        )

    return JSONResponse(
        {
            "canaries_minted": minted,
            "hits_total": total,
            "hits_unregistered_ids": unregistered,
            "hits_dropped_rate_limited": limiter.dropped,
            "unique_sources": uniq,
            "hits_by_surface": by_surface,
            "hits_by_concealment": by_conceal,
            "hits_by_arm": by_arm,
            "hits_by_agent_family_30d": by_family,
            "top_networks_30d": top_networks,
        },
        headers={"Cache-Control": "no-store"},
    )
