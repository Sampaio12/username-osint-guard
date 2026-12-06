"""username-osint-guard — defensive username-presence checker.

Check whether *your own* username exists on a configurable list of
public sites. Presence/absence + HTTP status only — no login, no
scraping of personal data.

Inspired by sherlock by sherlock-project
(https://github.com/sherlock-project/sherlock). This is an independent,
defensive re-implementation; no code was copied from Sherlock.
"""

from .checker import SiteResult, check_site, check_username, validate_username
from .sites import DEFAULT_SITES, Site, load_sites

__all__ = [
    "Site",
    "SiteResult",
    "DEFAULT_SITES",
    "check_site",
    "check_username",
    "load_sites",
    "validate_username",
]

__version__ = "1.0.0"
__author__ = "Marcelo Sampaio"
