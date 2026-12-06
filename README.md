# username-osint-guard

> **Audit your own digital footprint — defensively.**
> A blue-team username-presence checker that answers one question — *"where does my username show up?"* — with rate limits, strict timeouts, no personal-data collection, and a tamper-evident audit log.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-31%2F31%20passing-brightgreen.svg)](#tests)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#install)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](#install)

## Why it matters

If you reuse the same handle everywhere, you should know where it is visible. This tool maps the public presence of **your own** username across a configurable list of sites — without logging in, without scraping personal data, and without touching anyone else's accounts. It is built for defenders, SOC analysts, and anyone auditing their own exposure.

> **Inspired by [Sherlock](https://github.com/sherlock-project/sherlock) by the [Sherlock Project](https://github.com/sherlock-project)** — the original idea. This is an **independent, defensive re-implementation by Marcelo Sampaio**; **no code was copied from Sherlock**. Sherlock is MIT licensed, and so is this project.

## What it does — and what it does NOT do

| Does | Does NOT do |
|---|---|
| Check presence/absence of a username on public profile URLs | Log in to any site |
| Record HTTP status code + timing | Read or store response bodies |
| Rate-limit requests per site, cap concurrency, enforce strict timeouts | Scrape personal data (names, emails, photos, posts) |
| Write a tamper-evident audit log (JSONL, SHA-256 hash chain) | Check usernames that are not yours |
| Run fully offline in `--demo` mode | Execute shell commands |

## Security improvements over the original concept

- **Defensive-use guard** — live checks require `--confirm-own-account`. Without an explicit confirmation that the username is yours (or that you are authorised to audit it), the tool refuses to run.
- **Rate limiting + concurrency cap** — per-site minimum interval (default 0.5 s) and a maximum of 5 concurrent workers (configurable). The original concept fires many parallel requests with no throttle.
- **Strict timeouts** — per-request timeout (default 10 s), configurable.
- **No personal-data collection** — only presence/absence + status code are recorded. Response bodies are never read.
- **No redirect chasing** — redirects are not followed by default. A `3xx` is reported as `unknown`, never silently followed to another profile.
- **No false positives** — `403` / `429` / `3xx` / `5xx` are reported as `unknown`, not guessed as found/not-found.
- **Tamper-evident audit log** — every run appends a JSONL entry chained by SHA-256 (`prev_hash` + `hash`); tampering is detectable with `AuditLog.verify()`.
- **Offline demo mode** — `--demo` uses a deterministic fake fetcher, so tests and demos never touch the network.
- **Input validation** — usernames must match `^[A-Za-z0-9._-]{1,30}$` before any request is made.
- **Allowlist / known-sites filtering** — `--only-known-sites` and `--allowlist` limit which sites are checked.
- **Stdlib only** — no third-party dependencies, so nothing to audit, pin, or supply-chain attack.

## Install

Requires Python 3.10+.

```bash
git clone https://github.com/Sampaio12/username-osint-guard.git
cd username-osint-guard
python -m unittest discover -s tests -v
```

No installation step is needed to run it; `pip install -e .` also works and provides the `username-osint-guard` command.

## Usage

```bash
# Offline demo (no network, no confirmation needed)
python -m osint_guard Sampaio12 --demo

# Live check of YOUR OWN username (confirmation required)
python -m osint_guard Sampaio12 --confirm-own-account

# JSON report to a file
python -m osint_guard Sampaio12 --confirm-own-account --format json --out report.json

# Only the well-known, stable sites
python -m osint_guard Sampaio12 --confirm-own-account --only-known-sites

# Only specific sites
python -m osint_guard Sampaio12 --confirm-own-account --allowlist GitHub,GitLab,Dev.to

# Custom site list (see examples/sites.json)
python -m osint_guard Sampaio12 --confirm-own-account --sites examples/sites.json

# Tune politeness
python -m osint_guard Sampaio12 --confirm-own-account --max-workers 3 --timeout 8 --rate-limit 1.0
```

Example output:

```
username-osint-guard — defensive username-presence report
username: Sampaio12
checked: 18  found: 4  not found: 14  unknown: 0
------------------------------------------------------------
[FOUND    ] GitHub          200  https://github.com/Sampaio12
[not found] Instagram       404  https://www.instagram.com/Sampaio12
...
```

### Demo script

```bash
python examples/demo.py
```

Runs the offline demo, prints text + JSON reports, and writes a hash-chained audit entry to `examples/demo-audit.jsonl`.

## Configuration

### Custom sites file

A JSON list (or `{"sites": [...]}`) of objects:

```json
[
  {
    "name": "GitHub",
    "url_template": "https://github.com/{username}",
    "method": "HEAD",
    "exists_statuses": [200],
    "missing_statuses": [404],
    "known": true
  }
]
```

See [`examples/sites.json`](examples/sites.json).

### Audit log

Every run (unless `--no-audit-log`) appends one entry to `audit.jsonl` (configurable with `--audit-log`): timestamp, username, mode (`live`/`demo`), sites checked, summary and status codes — chained by SHA-256. Verify it in Python:

```python
from osint_guard.audit import AuditLog
print(AuditLog("audit.jsonl").verify())
```

## Project layout

```
osint_guard/
  __init__.py   public API
  __main__.py   python -m osint_guard
  cli.py        argument parsing, reports, defensive-use guard
  checker.py    validation, rate limiting, concurrent checking, fetchers
  sites.py      built-in site catalogue + JSON loading / filtering
  audit.py      JSONL audit log with SHA-256 hash chain
examples/
  demo.py       offline demo
  sites.json    example custom site list
tests/
  test_osint_guard.py   unittest suite (no real network)
```

## Tests

```bash
python -m unittest discover -s tests -v
```

**31/31 tests passing.** All tests run offline: live HTTP is exercised only against a local `http.server` on `127.0.0.1`; everything else uses injected fake fetchers.

## Credits

- **Original idea:** [Sherlock](https://github.com/sherlock-project/sherlock) by the Sherlock Project (MIT)
- **Defensive re-implementation:** [Marcelo Sampaio](https://github.com/Sampaio12)

## License

MIT — see [LICENSE](LICENSE). The original Sherlock project is also MIT licensed; this project is an independent re-implementation, not a fork.

## Author

**Marcelo Sampaio** ([@Sampaio12](https://github.com/Sampaio12)) — 3rd Sergeant, Brazilian Army · IT / Cybersecurity · Ethical hacking, Python, Linux.
