# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅        |

## Reporting a vulnerability

If you find a security issue, **do not open a public issue**. Instead,
open a private security advisory on GitHub, or contact the maintainer
via GitHub (@Sampaio12). Please include:

- a description of the issue and its impact;
- steps to reproduce;
- the version / commit you tested.

You will receive a response within a reasonable time, and the fix will
be credited in the release notes unless you ask otherwise.

## Security design of this tool

username-osint-guard is intentionally minimal, which is its main
defence:

- **Stdlib only** — no third-party dependencies to audit or keep updated.
- **No credentials, tokens, cookies or login** — the tool never handles
  secrets of any kind.
- **No shell execution** — usernames and site data are never passed to
  a shell; URLs are built with `urllib.parse.quote` from a validated
  username only.
- **Input validation** — usernames must match
  `^[A-Za-z0-9._-]{1,30}$` before any request is made.
- **No personal-data collection** — only presence/absence and the HTTP
  status code are recorded. Response bodies are never read or stored.
- **Redirects are not followed** — a 3xx is reported as `unknown`.
- **Strict timeouts, per-site rate limiting and a concurrency cap**
  (`--timeout`, `--rate-limit`, `--max-workers`) limit the load placed
  on checked sites.
- **Defensive-use guard** — live checks require
  `--confirm-own-account`, confirming the username is the user's own
  or one they are authorised to audit.
- **Tamper-evident audit log** — every run appends a JSONL entry
  chained by SHA-256; verify it with `AuditLog.verify()`.

## Out of scope

- This tool is not a way to enumerate other people's accounts, and
  issues requesting that capability will be closed.
- Availability / uptime of the third-party sites it checks is outside
  the scope of this project.
