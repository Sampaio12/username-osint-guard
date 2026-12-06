"""Tamper-evident audit log (JSONL with a SHA-256 hash chain).

Every check run appends one JSON object per line. Each entry carries
``prev_hash`` (the hash of the previous line, or all zeros for the
first) and ``hash`` — SHA-256 over the canonical JSON of the entry
without its own ``hash`` field. Editing or deleting a line breaks
the chain, which :meth:`AuditLog.verify` detects.

The log records *what was checked* (username, sites, counts, status
codes) — never passwords, tokens, page bodies or personal data.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GENESIS_PREV_HASH = "0" * 64


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(entry_without_hash: dict) -> str:
    """SHA-256 of the canonical JSON of an entry (without its hash)."""
    return hashlib.sha256(_canonical(entry_without_hash)).hexdigest()


class AuditLog:
    """Append-only JSONL audit log with a hash chain."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS_PREV_HASH
        last = GENESIS_PREV_HASH
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    last = json.loads(line)["hash"]
                except (json.JSONDecodeError, KeyError, TypeError):
                    # A corrupt line breaks the chain; verify() reports it.
                    return last
        return last

    def append(self, event: dict) -> dict:
        """Append ``event`` and return the stored entry (with hashes)."""
        entry = dict(event)
        entry["timestamp"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        entry["prev_hash"] = self._last_hash()
        entry["hash"] = entry_hash({k: v for k, v in entry.items()})
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
        return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def verify(self) -> tuple[bool, str]:
        """Verify the whole chain. Returns (ok, message)."""
        prev = GENESIS_PREV_HASH
        for index, entry in enumerate(self.entries()):
            stored = entry.get("hash")
            if entry.get("prev_hash") != prev:
                return False, f"line {index + 1}: prev_hash mismatch (chain broken)"
            recomputed = entry_hash({k: v for k, v in entry.items() if k != "hash"})
            if recomputed != stored:
                return False, f"line {index + 1}: hash mismatch (entry tampered)"
            prev = stored
        return True, f"ok: {len(self.entries())} entr{'y' if len(self.entries()) == 1 else 'ies'} verified"
