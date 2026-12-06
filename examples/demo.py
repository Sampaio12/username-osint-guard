#!/usr/bin/env python3
"""Offline demo for username-osint-guard.

Runs a full check for the username ``Sampaio12`` against the built-in
site list using the deterministic offline demo fetcher — no network,
no credentials, no personal data. Prints a text report and a JSON
report, and writes a hash-chained audit entry to ``demo-audit.jsonl``
next to this file (verify it with ``AuditLog(...).verify()``).

Run from the project root:
    python examples/demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from osint_guard.audit import AuditLog  # noqa: E402
from osint_guard.checker import check_username, demo_fetcher, summarize  # noqa: E402
from osint_guard.cli import format_json, format_text  # noqa: E402
from osint_guard.sites import DEFAULT_SITES  # noqa: E402

USERNAME = "Sampaio12"


def main() -> int:
    results = check_username(
        USERNAME, DEFAULT_SITES, fetcher=demo_fetcher, rate_limit_seconds=0
    )
    summary = summarize(results)

    print(format_text(USERNAME, results, summary))
    print("--- JSON report ---")
    print(format_json(USERNAME, results, summary))

    audit_path = Path(__file__).resolve().parent / "demo-audit.jsonl"
    AuditLog(audit_path).append(
        {
            "tool": "username-osint-guard",
            "username": USERNAME,
            "mode": "demo",
            "sites_checked": [r.site for r in results],
            "summary": summary,
            "status_codes": {r.site: r.status_code for r in results},
        }
    )
    ok, message = AuditLog(audit_path).verify()
    print(f"audit log: {audit_path} — verify: {message} (ok={ok})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
