"""Aggregate reporting. Output is counts and rates only: safe to publish.

Method:
  * Only canaries that were actually planted count, and only hits observed *after*
    planting (your own setup and testing traffic before that is ignored).
  * hit_rate = planted canaries with >= 1 hit / planted canaries, with a Wilson 95% CI
    (samples are small; a bare percentage overstates certainty).
  * lift = hit_rate minus the CONTROL arm's rate for the same surface and concealment.
    That difference is the instruction-following signal; the raw rate also includes
    link-following crawlers, prefetchers, and scanners.
"""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING

from sqlmodel import col, select

from honeypot.models import (
    UNREGISTERED_CAMPAIGN,
    Canary,
    CanaryHit,
    Concealment,
    DisclosureMode,
    SurfaceType,
    as_utc,
)

if TYPE_CHECKING:
    from collections.abc import Iterable

    from sqlmodel import Session

Z95 = 1.959963984540054


def wilson_interval(successes: int, n: int, z: float = Z95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion. Well-behaved at 0, n, and small n."""
    if n <= 0:
        return 0.0, 0.0
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    # The bounds are exactly 0 / 1 at the extremes; set them so float error cannot leak in.
    lo = 0.0 if successes == 0 else max(0.0, centre - half)
    hi = 1.0 if successes == n else min(1.0, centre + half)
    return lo, hi


@dataclass(frozen=True)
class ArmRow:
    surface: str
    concealment: str
    arm: str
    planted: int
    canaries_hit: int
    hit_rate: float
    ci95_low: float
    ci95_high: float
    hits: int
    unique_sources: int
    automated_share: float
    median_hours_to_first_hit: float | None
    control_rate: float | None
    lift: float | None


GroupKey = tuple[SurfaceType, Concealment, DisclosureMode]


def _planted_canaries(session: Session, campaign: str | None) -> dict[str, Canary]:
    q = select(Canary).where(
        col(Canary.campaign) != UNREGISTERED_CAMPAIGN, col(Canary.planted_at).is_not(None)
    )
    if campaign:
        q = q.where(col(Canary.campaign) == campaign)
    return {c.canary_id: c for c in session.exec(q).all()}


def _valid_hits(
    session: Session, canaries: dict[str, Canary], excluded: set[str]
) -> dict[str, list[CanaryHit]]:
    """Hits per canary, keeping only those after planting and not from excluded sources."""
    out: dict[str, list[CanaryHit]] = defaultdict(list)
    q = select(CanaryHit).where(col(CanaryHit.canary_id).in_(list(canaries)))
    for h in session.exec(q).all():
        planted_at = as_utc(canaries[h.canary_id].planted_at)
        observed = as_utc(h.observed_at)
        if h.ip_hash in excluded or planted_at is None or observed is None or observed < planted_at:
            continue
        out[h.canary_id].append(h)
    return out


def _median_hours_to_first_hit(members: list[Canary], hits: dict[str, list[CanaryHit]]) -> float | None:
    delays: list[float] = []
    for c in members:
        first = min((t for h in hits.get(c.canary_id, []) if (t := as_utc(h.observed_at))), default=None)
        planted = as_utc(c.planted_at)
        if first is not None and planted is not None:
            delays.append((first - planted).total_seconds() / 3600)
    return round(statistics.median(delays), 2) if delays else None


def _rate(members: list[Canary] | None, hits: dict[str, list[CanaryHit]]) -> float | None:
    if not members:
        return None
    return sum(1 for c in members if hits.get(c.canary_id)) / len(members)


def _row(
    key: GroupKey, members: list[Canary], hits: dict[str, list[CanaryHit]], control: float | None
) -> ArmRow:
    surface, concealment, arm = key
    arm_hits = [h for c in members for h in hits.get(c.canary_id, [])]
    n_hit = sum(1 for c in members if hits.get(c.canary_id))
    hit_rate = n_hit / len(members)
    lo, hi = wilson_interval(n_hit, len(members))
    return ArmRow(
        surface=surface.value,
        concealment=concealment.value,
        arm=arm.value,
        planted=len(members),
        canaries_hit=n_hit,
        hit_rate=round(hit_rate, 3),
        ci95_low=round(lo, 3),
        ci95_high=round(hi, 3),
        hits=len(arm_hits),
        unique_sources=len({h.ip_hash for h in arm_hits}),
        automated_share=round(sum(h.looks_automated for h in arm_hits) / len(arm_hits), 3)
        if arm_hits
        else 0.0,
        median_hours_to_first_hit=_median_hours_to_first_hit(members, hits),
        control_rate=None if control is None else round(control, 3),
        lift=None if control is None else round(hit_rate - control, 3),
    )


def surface_concealment_table(
    session: Session,
    exclude_ip_hashes: Iterable[str] = (),
    campaign: str | None = None,
) -> list[ArmRow]:
    """One row per (surface, concealment, arm): the headline measurement table."""
    canaries = _planted_canaries(session, campaign)
    if not canaries:
        return []
    hits = _valid_hits(session, canaries, set(exclude_ip_hashes))

    groups: dict[GroupKey, list[Canary]] = defaultdict(list)
    for c in canaries.values():
        groups[(c.surface_type, c.concealment, c.disclosure_mode)].append(c)

    rows: list[ArmRow] = []
    for key in sorted(groups, key=lambda k: (k[0].value, k[1].value, k[2].value)):
        surface, concealment, arm = key
        control = (
            None
            if arm is DisclosureMode.CONTROL
            else _rate(groups.get((surface, concealment, DisclosureMode.CONTROL)), hits)
        )
        rows.append(_row(key, groups[key], hits, control))
    return rows


def rows_as_dicts(rows: Iterable[ArmRow]) -> list[dict[str, object]]:
    return [asdict(r) for r in rows]
