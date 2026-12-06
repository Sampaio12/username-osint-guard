"""Site catalogue for username-osint-guard.

A site is only a name, a public profile URL template and the HTTP
status codes that mean "account exists" / "account does not exist".
No credentials, no login, no personal data is collected — the checker
only records presence/absence and the status code.

``{username}`` in ``url_template`` is replaced with the (validated,
URL-quoted) username. ``known`` marks the well-known, stable sites
used by ``--only-known-sites``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

# Username rules are enforced in checker.validate_username; the
# template only ever receives a validated username.
USER_AGENT = "username-osint-guard/1.0 (defensive own-account audit; +https://github.com/Sampaio12/username-osint-guard)"


@dataclass(frozen=True)
class Site:
    """One public site to check a username against."""

    name: str
    url_template: str
    method: str = "HEAD"
    exists_statuses: tuple[int, ...] = (200,)
    missing_statuses: tuple[int, ...] = (404,)
    known: bool = True

    def __post_init__(self) -> None:
        if "{username}" not in self.url_template:
            raise ValueError(f"site {self.name!r}: url_template must contain {{username}}")
        if self.method not in ("HEAD", "GET"):
            raise ValueError(f"site {self.name!r}: method must be HEAD or GET")

    def profile_url(self, username: str) -> str:
        from urllib.parse import quote

        return self.url_template.format(username=quote(username, safe=""))


DEFAULT_SITES: list[Site] = [
    Site("GitHub", "https://github.com/{username}"),
    Site("GitLab", "https://gitlab.com/{username}"),
    Site("Bitbucket", "https://bitbucket.org/{username}"),
    Site("Codeberg", "https://codeberg.org/{username}"),
    Site("SourceForge", "https://sourceforge.net/u/{username}"),
    Site("X", "https://x.com/{username}"),
    Site("Instagram", "https://www.instagram.com/{username}"),
    Site("Reddit", "https://www.reddit.com/user/{username}"),
    Site("Medium", "https://medium.com/@{username}"),
    Site("Dev.to", "https://dev.to/{username}"),
    Site("Hacker News", "https://news.ycombinator.com/user?id={username}"),
    Site("Stack Overflow", "https://stackoverflow.com/users/{username}", method="GET"),
    Site("Docker Hub", "https://hub.docker.com/u/{username}"),
    Site("PyPI", "https://pypi.org/user/{username}"),
    Site("npm", "https://www.npmjs.com/~{username}"),
    # Less stable / frequently rate-limited: not "known" for the
    # --only-known-sites fast path, but still checkable explicitly.
    Site("TikTok", "https://www.tiktok.com/@{username}", known=False),
    Site("Twitch", "https://www.twitch.tv/{username}", known=False),
    Site("Pinterest", "https://www.pinterest.com/{username}", known=False),
]



def site_from_dict(data: dict) -> Site:
    """Build a Site from a plain dict (e.g. from a JSON sites file)."""
    if not isinstance(data, dict):
        raise ValueError("each site entry must be an object")
    name = data.get("name")
    url_template = data.get("url_template") or data.get("url")
    if not name or not isinstance(name, str):
        raise ValueError("each site entry needs a string 'name'")
    if not url_template or not isinstance(url_template, str):
        raise ValueError(f"site {name!r}: needs a string 'url_template'")
    return Site(
        name=name,
        url_template=url_template,
        method=str(data.get("method", "HEAD")).upper(),
        exists_statuses=tuple(int(c) for c in data.get("exists_statuses", [200])),
        missing_statuses=tuple(int(c) for c in data.get("missing_statuses", [404])),
        known=bool(data.get("known", False)),
    )


def load_sites(path: str | Path) -> list[Site]:
    """Load a site list from a JSON file.

    Accepted shapes: a JSON list of site objects, or an object with a
    ``"sites"`` list. Raises ValueError on malformed input.
    """
    path = Path(path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"sites file not found: {path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"sites file is not valid JSON: {exc}") from exc
    if isinstance(raw, dict):
        raw = raw.get("sites")
    if not isinstance(raw, list) or not raw:
        raise ValueError("sites file must contain a non-empty list of sites")
    sites = [site_from_dict(entry) for entry in raw]
    names = [s.name.lower() for s in sites]
    if len(set(names)) != len(names):
        raise ValueError("sites file contains duplicate site names")
    return sites


def filter_sites(
    sites: list[Site],
    *,
    only_known: bool = False,
    allowlist: list[str] | None = None,
) -> list[Site]:
    """Apply --only-known-sites and --allowlist filters (in that order)."""
    result = list(sites)
    if only_known:
        result = [s for s in result if s.known]
    if allowlist is not None:
        wanted = {name.strip().lower() for name in allowlist if name.strip()}
        unknown = sorted(wanted - {s.name.lower() for s in result})
        if unknown:
            raise ValueError(f"unknown site(s) in allowlist: {', '.join(unknown)}")
        result = [s for s in result if s.name.lower() in wanted]
    if not result:
        raise ValueError("no sites left after filtering")
    return result
