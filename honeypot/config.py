"""Runtime configuration. Everything is env-overridable (prefix ``HP_``)."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Annotated, cast

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

DEFAULT_SALT = "dev-salt-change-me"
MIN_SALT_LENGTH = 32

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _no_proxies() -> list[IPNetwork]:
    return []


class ConfigError(RuntimeError):
    """Raised when settings are unsafe for the current environment."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HP_", env_file=".env", extra="ignore")

    env: str = Field(default="dev", description="dev | production")

    # Public base URL of the beacon. Canary payloads are built from this.
    beacon_base_url: str = Field(default="http://localhost:8000")

    # sqlite for local work; postgresql+psycopg://... in production.
    database_url: str = Field(default="sqlite:///./honeypot.db")

    # HMAC key for client IPs. Must be secret, long, and never rotated mid-study
    # (rotation breaks repeat-visitor analysis; leaking it lets IPv4 hashes be brute-forced).
    ip_hash_salt: str = Field(default=DEFAULT_SALT)

    research_contact: str = Field(default="research@example.org")
    study_name: str = Field(default="AI Agent Instruction-Following Measurement Study")

    # Token for /stats. Empty disables the endpoint.
    stats_token: str = Field(default="")

    # CIDRs of reverse proxies you control (e.g. "127.0.0.1/32,10.0.0.0/8").
    # Forwarding headers (X-Forwarded-For, CF-IPCountry, ...) are trusted ONLY when the
    # TCP peer is in this list. Empty means: never trust them.
    trusted_proxies: Annotated[list[IPNetwork], NoDecode] = Field(default_factory=_no_proxies)

    # Max recorded hits per source (hashed IP) per minute. Excess requests still get a
    # normal response but are not stored, so one client cannot flood the dataset.
    rate_limit_per_minute: int = Field(default=30, ge=1)

    # Optional local ASN database (.mmdb, GeoLite2-ASN schema) for request-time network
    # attribution. Empty disables it. See honeypot/enrich.py for free sources.
    asn_db_path: str = Field(default="")

    # Cap on stored header JSON per hit, in bytes.
    max_headers_bytes: int = Field(default=4096, ge=256)

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _parse_proxies(cls, v: object) -> list[IPNetwork]:
        if isinstance(v, str):
            items: list[str] = [p.strip() for p in v.split(",") if p.strip()]
        elif isinstance(v, (list, tuple)):
            items = [str(p) for p in cast("list[object] | tuple[object, ...]", v)]
        else:
            msg = "trusted_proxies must be a comma-separated string or a list"
            # ValueError, not TypeError: pydantic only wraps ValueError into a field-level error.
            raise ValueError(msg)  # noqa: TRY004
        return [ipaddress.ip_network(p, strict=False) for p in items]

    @property
    def is_production(self) -> bool:
        return self.env.lower() in {"prod", "production"}

    @property
    def disclosure_url(self) -> str:
        return f"{self.beacon_base_url.rstrip('/')}/about"

    def validate_for_environment(self) -> None:
        """Refuse unsafe production settings. Called by the app at startup."""
        if not self.is_production:
            return
        problems: list[str] = []
        if self.ip_hash_salt == DEFAULT_SALT or len(self.ip_hash_salt) < MIN_SALT_LENGTH:
            problems.append(f"HP_IP_HASH_SALT must be set to a secret of >= {MIN_SALT_LENGTH} chars")
        if not self.beacon_base_url.startswith("https://"):
            problems.append("HP_BEACON_BASE_URL must use https:// in production")
        if self.research_contact == "research@example.org":
            problems.append("HP_RESEARCH_CONTACT must be a real address (it is published on /about)")
        if problems:
            raise ConfigError("unsafe production config: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()
