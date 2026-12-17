"""Request-time network enrichment: client IP -> autonomous system (ASN).

Why at request time: raw IPs are never stored, so this is the only moment the lookup is
possible. Only the ASN number and organisation are kept.

Why it matters: a user agent is a claim anyone can make. The network a request comes
from (e.g. an AI provider's own ASN) is much harder to fake, so it is the stronger
evidence when attributing hits.

The lookup is fully local (an .mmdb file read into memory): no network calls, nothing
about visitors leaves the machine. Compatible databases (GeoLite2-ASN schema):
  * DB-IP "IP to ASN Lite" (free, CC BY 4.0, no account): https://db-ip.com/db/lite.php
  * MaxMind GeoLite2-ASN (free account required)
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING

import maxminddb

from honeypot.config import ConfigError, get_settings

if TYPE_CHECKING:
    from maxminddb.reader import Reader

MAX_ORG_LEN = 128


@lru_cache(maxsize=1)
def asn_reader() -> Reader | None:
    """Open the configured ASN database once per process. None when not configured."""
    path = get_settings().asn_db_path
    if not path:
        return None
    if not Path(path).is_file():
        msg = f"HP_ASN_DB_PATH points to a missing file: {path}"
        raise ConfigError(msg)
    try:
        return maxminddb.open_database(path)
    except (ValueError, maxminddb.InvalidDatabaseError) as exc:
        msg = f"HP_ASN_DB_PATH is not a valid .mmdb database: {path} ({exc})"
        raise ConfigError(msg) from exc


def lookup_asn(ip: str | None) -> tuple[int | None, str | None]:
    """Return (asn, organisation) for an IP, or (None, None) if unknown or not configured."""
    reader = asn_reader()
    if reader is None or not ip:
        return None, None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None, None
    if not addr.is_global:  # private/loopback/documentation ranges have no public ASN
        return None, None
    record = reader.get(str(addr))
    if not isinstance(record, dict):
        return None, None
    number = record.get("autonomous_system_number")
    org = record.get("autonomous_system_organization")
    return (
        number if isinstance(number, int) else None,
        org[:MAX_ORG_LEN] if isinstance(org, str) else None,
    )


def reset() -> None:
    """Close and forget the reader. Used by tests after changing settings."""
    if asn_reader.cache_info().currsize:
        reader = asn_reader()
        if reader is not None:
            reader.close()
    asn_reader.cache_clear()
