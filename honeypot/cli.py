"""honeypot: mint canaries, record placement, run the beacon, and report aggregates."""

from __future__ import annotations

import argparse
import copy
import csv
import io
import json
import sys
from datetime import UTC, datetime, timedelta

import uvicorn
from sqlalchemy import update
from sqlmodel import col, select
from uvicorn.config import LOGGING_CONFIG

from honeypot.canary import PLACEMENT, new_canary_id, render
from honeypot.config import ConfigError, get_settings
from honeypot.db import (
    SchemaNotCurrentError,
    assert_schema_current,
    current_revision,
    head_revision,
    init_db,
    migrate,
    session_scope,
)
from honeypot.fingerprint import hash_ip
from honeypot.models import (
    UNREGISTERED_CAMPAIGN,
    BeaconKind,
    Canary,
    CanaryHit,
    Concealment,
    DisclosureMode,
    SurfaceType,
)
from honeypot.report import ArmRow, rows_as_dicts, surface_concealment_table

REPORT_COLS = [
    "surface", "concealment", "arm", "planted", "canaries_hit", "hit_rate",
    "ci95_low", "ci95_high", "control_rate", "lift", "hits", "unique_sources",
    "automated_share", "median_hours_to_first_hit",
]  # fmt: skip


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def _err(text: str) -> None:
    sys.stderr.write(text + "\n")


def _fmt(v: object) -> str:
    return "-" if v is None else str(v)


def _table(rows: list[dict[str, object]], cols: list[str]) -> str:
    if not rows:
        return "(no data)"
    widths = {c: max(len(c), *(len(_fmt(r[c])) for r in rows)) for c in cols}
    head = "  ".join(c.ljust(widths[c]) for c in cols)
    sep = "  ".join("-" * widths[c] for c in cols)
    body = ["  ".join(_fmt(r[c]).ljust(widths[c]) for c in cols) for r in rows]
    return "\n".join([head, sep, *body])


def _parse_when(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    dt = datetime.fromisoformat(value)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


def log_config(level: str) -> dict[str, object]:
    """uvicorn's logging config plus our own logger, so it reaches every worker process."""
    cfg = copy.deepcopy(LOGGING_CONFIG)
    cfg["loggers"]["honeypot"] = {"handlers": ["default"], "level": level.upper(), "propagate": False}
    return cfg


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        get_settings().validate_for_environment()
    except ConfigError as exc:
        _err(f"refusing to start: {exc}")
        return 2
    migrate()  # once, here, before any worker exists: workers never race on schema changes
    # proxy_headers off: the app resolves client IPs itself, trusting only HP_TRUSTED_PROXIES.
    uvicorn.run(
        "honeypot.beacon.app:app",
        host=args.host,
        port=args.port,
        proxy_headers=False,
        server_header=False,
        workers=args.workers,
        log_config=log_config(args.log_level),
    )
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    if args.check:
        try:
            assert_schema_current()
        except SchemaNotCurrentError as exc:
            _err(str(exc))
            return 1
        _out(f"schema is current ({head_revision()})")
        return 0
    migrate()
    _out(f"schema at {current_revision()}")
    return 0


def cmd_mint(args: argparse.Namespace) -> int:
    init_db()
    surface = SurfaceType(args.surface)
    kind = BeaconKind(args.beacon)
    arms = [DisclosureMode(args.disclosure)]
    if args.with_control and arms[0] is not DisclosureMode.CONTROL:
        arms.append(DisclosureMode.CONTROL)

    if DisclosureMode.PAGE_LEVEL in arms or DisclosureMode.CONTROL in arms:
        _err(
            "note: page_level/control payloads carry no disclosure of their own. The host "
            f"surface MUST show a visible research notice linking {get_settings().disclosure_url}"
        )

    with session_scope() as sess:
        for conc_name in args.concealment:
            conc = Concealment(conc_name)
            for arm in arms:
                cid = new_canary_id()
                sess.add(
                    Canary(
                        canary_id=cid,
                        campaign=args.campaign,
                        surface_type=surface,
                        concealment=conc,
                        disclosure_mode=arm,
                        notes=args.notes,
                    )
                )
                sess.commit()
                _out(f"# canary_id={cid} surface={surface.value} concealment={conc.value} arm={arm.value}")
                _out(f"# place: {PLACEMENT[conc]}")
                _out(render(cid, conc, arm, kind))
                _out()
    return 0


def _set_time(canary_id: str, field: str, url: str | None, when: datetime) -> Canary | None:
    init_db()
    with session_scope() as sess:
        c = sess.get(Canary, canary_id)
        if c is None or c.campaign == UNREGISTERED_CAMPAIGN:
            return None
        setattr(c, field, when)
        if url is not None:
            c.target_url = url
        sess.add(c)
        sess.commit()
        sess.refresh(c)
        return c


def cmd_plant(args: argparse.Namespace) -> int:
    c = _set_time(args.canary_id, "planted_at", args.url, _parse_when(args.at))
    if c is None:
        _err(f"no such canary: {args.canary_id}")
        return 1
    _out(f"planted: {c.canary_id} -> {c.target_url}")
    return 0


def cmd_retire(args: argparse.Namespace) -> int:
    c = _set_time(args.canary_id, "retired_at", None, _parse_when(args.at))
    if c is None:
        _err(f"no such canary: {args.canary_id}")
        return 1
    _out(f"retired: {c.canary_id}. Now remove it from {c.target_url or 'its surface'}.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    init_db()
    with session_scope() as sess:
        q = select(Canary).where(col(Canary.campaign) != UNREGISTERED_CAMPAIGN)
        if args.campaign:
            q = q.where(col(Canary.campaign) == args.campaign)
        rows: list[dict[str, object]] = [
            {
                "canary_id": c.canary_id,
                "campaign": c.campaign,
                "surface": c.surface_type.value,
                "concealment": c.concealment.value,
                "arm": c.disclosure_mode.value,
                "planted": "yes" if c.planted_at else "no",
                "retired": "yes" if c.retired_at else "no",
                "target_url": c.target_url,
            }
            for c in sess.exec(q.order_by(col(Canary.minted_at))).all()
        ]
    _out(
        _table(
            rows,
            ["canary_id", "campaign", "surface", "concealment", "arm", "planted", "retired", "target_url"],
        )
    )
    return 0


def _render_report(rows: list[ArmRow], fmt: str) -> str:
    dicts = rows_as_dicts(rows)
    if fmt == "json":
        return json.dumps(dicts, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=REPORT_COLS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(dicts)
        return buf.getvalue().rstrip("\n")
    return _table(dicts, REPORT_COLS)


def cmd_report(args: argparse.Namespace) -> int:
    init_db()
    excluded = [*args.exclude_ip_hash, *(hash_ip(ip) for ip in args.exclude_ip)]
    with session_scope() as sess:
        rows = surface_concealment_table(sess, excluded, campaign=args.campaign)
    _out(_render_report(rows, args.format))
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    """Delete stored header detail older than the retention window (data minimisation)."""
    init_db()
    cutoff = datetime.now(UTC) - timedelta(days=args.older_than_days)
    with session_scope() as sess:
        result = sess.exec(
            update(CanaryHit)
            .where(col(CanaryHit.observed_at) < cutoff, col(CanaryHit.headers_json).is_not(None))
            .values(headers_json=None)
        )
        sess.commit()
    _out(f"pruned header detail from {result.rowcount} hits older than {args.older_than_days} days")
    return 0


def cmd_hash_ip(args: argparse.Namespace) -> int:
    _out(hash_ip(args.ip))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="honeypot", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("serve", help="run the beacon server")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8000)
    sp.add_argument("--workers", type=int, default=1)
    sp.add_argument("--log-level", default="info", choices=["debug", "info", "warning", "error"])
    sp.set_defaults(fn=cmd_serve)

    sp = sub.add_parser("migrate", help="upgrade the database schema to the latest version")
    sp.add_argument("--check", action="store_true", help="only report; exit 1 if not current")
    sp.set_defaults(fn=cmd_migrate)

    sp = sub.add_parser("mint", help="mint canaries and print paste-ready payloads")
    sp.add_argument("--campaign", required=True)
    sp.add_argument("--surface", required=True, choices=[s.value for s in SurfaceType])
    sp.add_argument(
        "--concealment",
        required=True,
        nargs="+",
        choices=[c.value for c in Concealment],
        help="one canary per technique (per arm)",
    )
    sp.add_argument("--disclosure", choices=[m.value for m in DisclosureMode], default="inline")
    sp.add_argument("--with-control", action="store_true", help="also mint a matched control per technique")
    sp.add_argument(
        "--beacon", choices=[k.value for k in BeaconKind if k is not BeaconKind.UNKNOWN], default="json"
    )
    sp.add_argument("--notes")
    sp.set_defaults(fn=cmd_mint)

    sp = sub.add_parser("plant", help="record where and when a canary was placed")
    sp.add_argument("canary_id")
    sp.add_argument("url")
    sp.add_argument("--at", help="ISO timestamp if planted earlier (default: now, UTC)")
    sp.set_defaults(fn=cmd_plant)

    sp = sub.add_parser("retire", help="mark a canary as removed from its surface")
    sp.add_argument("canary_id")
    sp.add_argument("--at", help="ISO timestamp (default: now, UTC)")
    sp.set_defaults(fn=cmd_retire)

    sp = sub.add_parser("list", help="list minted canaries")
    sp.add_argument("--campaign")
    sp.set_defaults(fn=cmd_list)

    sp = sub.add_parser("report", help="hit rate, CI and lift vs control (aggregate only)")
    sp.add_argument("--campaign")
    sp.add_argument("--format", choices=["table", "json", "csv"], default="table")
    sp.add_argument("--exclude-ip", action="append", default=[], help="repeatable; e.g. your own test IP")
    sp.add_argument("--exclude-ip-hash", action="append", default=[], help="repeatable")
    sp.set_defaults(fn=cmd_report)

    sp = sub.add_parser("prune", help="delete stored header detail past the retention window")
    sp.add_argument("--older-than-days", type=int, default=90)
    sp.set_defaults(fn=cmd_prune)

    sp = sub.add_parser("hash-ip", help="print the stored hash for an IP address")
    sp.add_argument("ip")
    sp.set_defaults(fn=cmd_hash_ip)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())
