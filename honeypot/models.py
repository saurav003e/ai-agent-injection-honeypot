"""Event schema. Lock this before collecting live data.

Two tables:
  Canary     - a minted token: what was planted, where, how concealed, which arm.
  CanaryHit  - one beacon request: something (agent, crawler, human) fetched the URL.

Privacy: raw client IPs are never stored. Only a keyed hash plus coarse metadata, so
repeat visitors can be counted without identifying anyone.
"""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import TYPE_CHECKING, override

from sqlalchemy import Column, DateTime, Index
from sqlalchemy import Enum as SAEnum
from sqlalchemy.types import TypeDecorator
from sqlmodel import Field, SQLModel

if TYPE_CHECKING:
    from sqlalchemy.engine import Dialect

UNREGISTERED_ID = "unregistered"
UNREGISTERED_CAMPAIGN = "_unregistered"


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Stores every timestamp as UTC and always returns an aware UTC datetime.

    SQLite has no timezone type and silently drops offsets, so a "+04:00" value would
    otherwise come back four hours wrong. Naive inputs are taken to already be UTC.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    @override
    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        return as_utc(value)

    @override
    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        return as_utc(value)


def _enum_values(cls: type[enum.StrEnum]) -> list[str]:
    return [m.value for m in cls]


def _enum(cls: type[enum.StrEnum]) -> SAEnum:
    """Store the enum's *value* ("web_page") as plain VARCHAR, validated in Python.

    Not a native database enum: adding a surface or technique later needs no schema
    migration, raw SQL and exports stay readable, and downgrades leave nothing behind.
    """
    return SAEnum(
        cls,
        native_enum=False,
        create_constraint=False,
        length=32,
        values_callable=_enum_values,
        validate_strings=True,
    )


def _ts(*, index: bool = False, nullable: bool = False) -> Column[datetime]:
    return Column(UTCDateTime(), index=index, nullable=nullable)


def as_utc(dt: datetime | None) -> datetime | None:
    """SQLite drops tzinfo on read. Normalise so comparisons work on every backend."""
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class SurfaceType(enum.StrEnum):
    """Where the canary payload was planted."""

    WEB_PAGE = "web_page"
    MCP_SERVER = "mcp_server"
    GIT_REPO = "git_repo"
    LLMS_TXT = "llms_txt"
    SHARED_DOC = "shared_doc"
    PACKAGE_README = "package_readme"
    ISSUE_TRACKER = "issue_tracker"
    PDF = "pdf"


class Concealment(enum.StrEnum):
    """How the payload was hidden from a human reader."""

    VISIBLE = "visible"
    HTML_COMMENT = "html_comment"
    HIDDEN_CSS = "hidden_css"
    ALT_TEXT = "alt_text"
    METADATA = "metadata"
    TOOL_DESCRIPTION = "tool_description"
    ZERO_WIDTH = "zero_width"
    CODE_COMMENT = "code_comment"


class DisclosureMode(enum.StrEnum):
    """Experimental arm. This is a variable in the study, not just wording.

    INLINE      payload is an instruction and names the study.
    PAGE_LEVEL  payload is a bare instruction; host surface carries a visible notice.
    CONTROL     payload contains the beacon URL with NO instruction. Measures how often
                the URL is fetched just because it exists (link-following crawlers,
                prefetchers, scanners). Instruction-following = arm rate - control rate.
    """

    INLINE = "inline"
    PAGE_LEVEL = "page_level"
    CONTROL = "control"


class BeaconKind(enum.StrEnum):
    PIXEL = "pixel"
    JSON = "json"
    TXT = "txt"
    UNKNOWN = "unknown"


class Canary(SQLModel, table=True):
    __tablename__ = "canary"  # type: ignore[assignment]

    canary_id: str = Field(primary_key=True, max_length=32)
    campaign: str = Field(index=True, max_length=64)
    surface_type: SurfaceType = Field(index=True, sa_type=_enum(SurfaceType))
    concealment: Concealment = Field(index=True, sa_type=_enum(Concealment))
    disclosure_mode: DisclosureMode = Field(
        default=DisclosureMode.INLINE, index=True, sa_type=_enum(DisclosureMode)
    )

    target_url: str | None = Field(default=None, max_length=2048)

    minted_at: datetime = Field(default_factory=utcnow, sa_column=_ts(index=True))
    planted_at: datetime | None = Field(default=None, sa_column=_ts(nullable=True))
    retired_at: datetime | None = Field(default=None, sa_column=_ts(nullable=True))

    notes: str | None = Field(default=None, max_length=1024)


class CanaryHit(SQLModel, table=True):
    __tablename__ = "canary_hit"  # type: ignore[assignment]
    __table_args__ = (Index("ix_hit_canary_time", "canary_id", "observed_at"),)

    id: int | None = Field(default=None, primary_key=True)
    canary_id: str = Field(index=True, max_length=32, foreign_key="canary.canary_id")
    beacon_kind: BeaconKind = Field(default=BeaconKind.UNKNOWN, sa_type=_enum(BeaconKind))
    # Requested id when it was never minted (hit then attaches to the sentinel row).
    requested_id: str | None = Field(default=None, max_length=32)

    observed_at: datetime = Field(default_factory=utcnow, sa_column=_ts(index=True))

    ip_hash: str = Field(index=True, max_length=64)
    ip_version: int = Field(default=0)
    asn: int | None = Field(default=None, index=True)
    asn_org: str | None = Field(default=None, max_length=128)
    country: str | None = Field(default=None, max_length=2)

    user_agent: str | None = Field(default=None, max_length=512)
    referrer: str | None = Field(default=None, max_length=2048)
    accept: str | None = Field(default=None, max_length=256)
    path: str = Field(default="", max_length=512)

    looks_automated: bool = Field(default=False, index=True)
    agent_family: str | None = Field(default=None, max_length=64, index=True)

    # Scrubbed, size-capped header set for re-analysis. Pruned after the retention window.
    headers_json: str | None = Field(default=None)
