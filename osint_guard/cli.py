"""Command-line interface for username-osint-guard.

Defensive-use guard: a live check only runs when the user passes
``--confirm-own-account`` — an explicit statement that the username
being checked is their own (or one they are authorised to audit).
``--demo`` is offline and needs no confirmation.

Usage:
    python -m osint_guard.cli Sampaio12 --confirm-own-account
    python -m osint_guard.cli Sampaio12 --demo
    python -m osint_guard.cli Sampaio12 --demo --format json --out report.json
    python -m osint_guard.cli Sampaio12 --confirm-own-account --only-known-sites
    python -m osint_guard.cli Sampaio12 --confirm-own-account --sites examples/sites.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import AuditLog
from .checker import check_username, demo_fetcher, summarize, validate_username
from .sites import DEFAULT_SITES, filter_sites, load_sites

DEFENSIVE_NOTICE = (
    "Defensive use only: check only usernames you own or are authorised "
    "to audit. This tool records presence/absence and HTTP status only — "
    "no login, no personal data."
)


def format_text(username: str, results, summary: dict) -> str:
    lines = [
        "username-osint-guard — defensive username-presence report",
        f"username: {username}",
        f"checked: {summary['checked']}  found: {summary['found']}  "
        f"not found: {summary['not_found']}  unknown: {summary['unknown']}",
        "-" * 60,
    ]
    for r in results:
        if r.exists is True:
            state = "FOUND"
        elif r.exists is False:
            state = "not found"
        else:
            state = "unknown"
        code = str(r.status_code) if r.status_code is not None else "-"
        extra = f" ({r.error})" if r.error else ""
        lines.append(f"[{state:9}] {r.site:15} {code:>4}  {r.url}{extra}")
    lines.append("-" * 60)
    lines.append(DEFENSIVE_NOTICE)
    return "\n".join(lines) + "\n"


def format_json(username: str, results, summary: dict) -> str:
    report = {
        "tool": "username-osint-guard",
        "username": username,
        "summary": summary,
        "results": [r.as_dict() for r in results],
        "defensive_use_only": True,
        "note": DEFENSIVE_NOTICE,
    }
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="username-osint-guard",
        description="Defensive username-presence checker for your OWN accounts. "
        + DEFENSIVE_NOTICE,
    )
    parser.add_argument("username", nargs="?", help="username to check (your own)")
    parser.add_argument(
        "--confirm-own-account",
        action="store_true",
        help="confirm the username is your own / you are authorised to audit it (required for live checks)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="offline demo mode: deterministic fake results, no network",
    )
    parser.add_argument("--sites", type=Path, help="JSON file with a custom site list")
    parser.add_argument(
        "--only-known-sites",
        action="store_true",
        help="check only the well-known, stable sites from the built-in list",
    )
    parser.add_argument(
        "--allowlist",
        help="comma-separated site names to check (all others are skipped)",
    )
    parser.add_argument(
        "--format", choices=["text", "json"], default="text",
        help="report format (default: text)",
    )
    parser.add_argument("--out", type=Path, help="write the report to this file")
    parser.add_argument(
        "--audit-log", type=Path, default=Path("audit.jsonl"),
        help="JSONL audit log with SHA-256 hash chain (default: audit.jsonl)",
    )
    parser.add_argument(
        "--no-audit-log", action="store_true",
        help="do not write an audit log entry",
    )
    parser.add_argument(
        "--max-workers", type=int, default=5,
        help="concurrency cap (default: 5)",
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0,
        help="per-request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--rate-limit", type=float, default=0.5,
        help="minimum seconds between requests to the same site (default: 0.5)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.username:
        print("error: a username is required", file=sys.stderr)
        return 2
    try:
        username = validate_username(args.username)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not args.demo and not args.confirm_own_account:
        print(
            "error: live checks require --confirm-own-account\n"
            "  (confirm the username is your own or you are authorised to audit it).\n"
            "  Use --demo for an offline demo with no network.",
            file=sys.stderr,
        )
        return 2

    try:
        sites = load_sites(args.sites) if args.sites else list(DEFAULT_SITES)
        sites = filter_sites(
            sites,
            only_known=args.only_known_sites,
            allowlist=args.allowlist.split(",") if args.allowlist else None,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    fetcher = demo_fetcher if args.demo else None
    try:
        results = check_username(
            username,
            sites,
            max_workers=args.max_workers,
            timeout=args.timeout,
            rate_limit_seconds=args.rate_limit,
            fetcher=fetcher,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    summary = summarize(results)
    report = format_json(username, results, summary) if args.format == "json" else format_text(username, results, summary)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"report written to {args.out}")
    else:
        print(report, end="")

    if not args.no_audit_log:
        try:
            AuditLog(args.audit_log).append(
                {
                    "tool": "username-osint-guard",
                    "username": username,
                    "mode": "demo" if args.demo else "live",
                    "sites_checked": [r.site for r in results],
                    "summary": summary,
                    "status_codes": {r.site: r.status_code for r in results},
                }
            )
        except OSError as exc:
            print(f"warning: could not write audit log: {exc}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
