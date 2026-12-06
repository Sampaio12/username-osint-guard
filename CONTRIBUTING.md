# Contributing to username-osint-guard

Thanks for helping improve this defensive tool. Please read this first.

## Ground rules

This is a **defensive** tool: it checks presence/absence of *your own*
username on public profile pages, and nothing else. Contributions must
keep it that way:

- **No login, no credentials, no cookies, no scraping of personal data.**
  Only presence/absence + HTTP status code may be recorded.
- **No checking of other people's usernames** as a feature. The
  `--confirm-own-account` guard must stay in place for live checks.
- **No shell execution**, no new network behaviour without timeouts,
  rate limiting and a concurrency cap.
- **Stdlib only.** Do not add third-party dependencies.
- **No code copied from Sherlock** (or any other project) — write
  original code and keep the attribution in the READMEs.

## How to contribute

1. Fork the repository and create a branch from `main`.
2. Make your change, keeping it focused (one feature/fix per PR).
3. Add or update tests in `tests/test_osint_guard.py`. Tests must run
   offline — use injected fake fetchers or the local `http.server`
   fixture already in the suite; never hit the real internet.
4. Run the full suite and the demo before opening the PR:

   ```bash
   python -m unittest discover -s tests -v
   python examples/demo.py
   python -m osint_guard Sampaio12 --demo
   ```

5. Update `README.md` and `README-pt.md` if behaviour or flags change.
6. Open a pull request describing what changed and why, and how you
   tested it.

## Adding a site

Add an entry to `DEFAULT_SITES` in `osint_guard/sites.py` (or to your
own JSON file — see `examples/sites.json`):

- `name`: human-readable site name.
- `url_template`: public profile URL containing `{username}`.
- `method`: `HEAD` (preferred) or `GET`.
- `exists_statuses` / `missing_statuses`: status codes that mean
  found / not found (usually `[200]` / `[404]`).
- `known`: `true` only for stable, well-known sites — this controls
  `--only-known-sites`.

Only add sites with a public profile page that does not require login.

## Code style

- Python 3.10+, type hints where useful, short and readable functions.
- Keep the CLI help text and the defensive notice in sync between
  `osint_guard/cli.py`, `README.md` and `README-pt.md`.
