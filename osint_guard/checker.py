"""Username presence checker — stdlib only, defensive by design.

Rules enforced here (not just documented):

* Input validation: usernames must match ``^[A-Za-z0-9._-]{1,30}$``.
  Anything else is rejected before any request is made.
* No login, no cookies, no credentials, no shell execution.
* Only presence/absence + HTTP status code are recorded. Response
  bodies are never read or stored.
* Redirects are NOT followed by default (a 3xx is reported as
  "unknown", not silently chased to another profile).
* Strict timeouts and a per-site rate limit, plus a concurrency cap.
* A ``fetcher`` callable can be injected (used by the tests and by
  ``--demo``) so no test ever touches the real network.
"""

from __future__ import annotations

import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable

from .sites import USER_AGENT, Site

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,30}$")
MAX_WORKERS = 5
DEFAULT_TIMEOUT = 10.0
DEFAULT_RATE_LIMIT_SECONDS = 0.5


def validate_username(username: str) -> str:
    """Validate a username; return it unchanged or raise ValueError."""
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise ValueError(
            "invalid username: use 1-30 characters, only letters, digits, '.', '_' and '-'"
        )
    return username


# A fetcher takes (site, url, timeout) and returns an HTTP status code.
# It raises on transport errors; the checker turns those into a result
# with exists=None instead of crashing the whole run.
Fetcher = Callable[[Site, str, float], int]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib follows redirects by default; this handler disables that."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


def default_fetcher(site: Site, url: str, timeout: float) -> int:
    """Real HTTP fetcher (stdlib urllib). HEAD, falling back to GET on 405.

    Bodies are never read. Redirects are not followed: urllib raises
    HTTPError for a 3xx when the redirect handler returns None, and
    the status code is recovered from the exception.
    """
    opener = urllib.request.build_opener(_NoRedirectHandler)
    request = urllib.request.Request(
        url, method=site.method, headers={"User-Agent": USER_AGENT}
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        # HTTPError *is* a response: 404, 403, 429, 405, 3xx, ...
        if exc.code == 405 and site.method == "HEAD":
            get_request = urllib.request.Request(
                url, method="GET", headers={"User-Agent": USER_AGENT}
            )
            try:
                with opener.open(get_request, timeout=timeout) as response:
                    return int(response.status)
            except urllib.error.HTTPError as get_exc:
                return int(get_exc.code)
        return int(exc.code)


class RateLimiter:
    """Per-site minimum interval between requests (thread-safe)."""

    def __init__(self, min_interval: float = DEFAULT_RATE_LIMIT_SECONDS) -> None:
        self.min_interval = max(0.0, min_interval)
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}

    def wait(self, site_name: str) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            previous = self._last.get(site_name, 0.0)
            delay = self.min_interval - (now - previous)
            self._last[site_name] = now + max(0.0, delay)
        if delay > 0:
            time.sleep(delay)


@dataclass(frozen=True)
class SiteResult:
    site: str
    username: str
    url: str
    status_code: int | None
    exists: bool | None  # True found / False not found / None unknown
    error: str | None = None
    elapsed_ms: float = 0.0

    def as_dict(self) -> dict:
        return {
            "site": self.site,
            "username": self.username,
            "url": self.url,
            "status_code": self.status_code,
            "exists": self.exists,
            "error": self.error,
            "elapsed_ms": round(self.elapsed_ms, 1),
        }


def interpret(site: Site, status_code: int | None, error: str | None) -> bool | None:
    """Map a status code to presence/absence/unknown."""
    if error is not None or status_code is None:
        return None
    if status_code in site.exists_statuses:
        return True
    if status_code in site.missing_statuses:
        return False
    # 403/429/3xx/5xx etc: the site refused or redirected — do not
    # guess. Report "unknown" instead of a false positive/negative.
    return None


def check_site(
    site: Site,
    username: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Fetcher | None = None,
    rate_limiter: RateLimiter | None = None,
) -> SiteResult:
    validate_username(username)
    url = site.profile_url(username)
    if rate_limiter is not None:
        rate_limiter.wait(site.name)
    started = time.monotonic()
    try:
        status = (fetcher or default_fetcher)(site, url, timeout)
        error = None
    except Exception as exc:  # timeouts, DNS, connection errors, ...
        status, error = None, f"{type(exc).__name__}: {exc}"
    elapsed_ms = (time.monotonic() - started) * 1000
    return SiteResult(
        site=site.name,
        username=username,
        url=url,
        status_code=status,
        exists=interpret(site, status, error),
        error=error,
        elapsed_ms=elapsed_ms,
    )


def check_username(
    username: str,
    sites: list[Site],
    *,
    max_workers: int = MAX_WORKERS,
    timeout: float = DEFAULT_TIMEOUT,
    rate_limit_seconds: float = DEFAULT_RATE_LIMIT_SECONDS,
    fetcher: Fetcher | None = None,
) -> list[SiteResult]:
    """Check ``username`` against ``sites`` concurrently (capped).

    Results are returned sorted by site name so output is stable
    regardless of thread completion order.
    """
    validate_username(username)
    if not sites:
        raise ValueError("no sites to check")
    if max_workers < 1:
        raise ValueError("max_workers must be >= 1")
    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    limiter = RateLimiter(rate_limit_seconds)
    results: list[SiteResult] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(
                check_site, site, username,
                timeout=timeout, fetcher=fetcher, rate_limiter=limiter,
            ): site
            for site in sites
        }
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.site.lower())


def demo_fetcher(site: Site, url: str, timeout: float) -> int:
    """Deterministic offline fetcher for --demo / examples.

    No network at all. Pretends the username exists on a fixed set of
    well-known developer sites and nowhere else, so the demo output
    is stable and safe to run anywhere.
    """
    demo_exists = {"GitHub", "GitLab", "Dev.to", "Stack Overflow"}
    return 200 if site.name in demo_exists else 404


def summarize(results: list[SiteResult]) -> dict:
    """Counts for a report: found / not found / unknown / errored."""
    return {
        "checked": len(results),
        "found": sum(1 for r in results if r.exists is True),
        "not_found": sum(1 for r in results if r.exists is False),
        "unknown": sum(1 for r in results if r.exists is None),
    }
