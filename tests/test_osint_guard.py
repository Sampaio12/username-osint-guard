"""Tests for username-osint-guard. Stdlib unittest only.

No test touches the real internet: live HTTP is exercised only
against a local http.server on 127.0.0.1, everything else uses
injected fake fetchers or the offline demo fetcher.
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from osint_guard.audit import AuditLog  # noqa: E402
from osint_guard.checker import (  # noqa: E402
    RateLimiter,
    check_site,
    check_username,
    default_fetcher,
    demo_fetcher,
    interpret,
    summarize,
    validate_username,
)
from osint_guard.cli import format_json, format_text, main  # noqa: E402
from osint_guard.sites import (  # noqa: E402
    DEFAULT_SITES,
    Site,
    filter_sites,
    load_sites,
)

SITES = [
    Site("Alpha", "https://alpha.example/{username}"),
    Site("Beta", "https://beta.example/{username}", method="GET"),
    Site("Gamma", "https://gamma.example/{username}", known=False),
]


def fake_fetcher_factory(mapping, calls=None):
    """Return a fetcher returning mapping[site.name] (default 404)."""

    def fetcher(site, url, timeout):
        if calls is not None:
            calls.append((site.name, url))
        status = mapping.get(site.name, 404)
        if isinstance(status, Exception):
            raise status
        return status

    return fetcher


class TestValidateUsername(unittest.TestCase):
    def test_valid(self):
        for name in ("Sampaio12", "a", "user.name_1-x", "A" * 30):
            self.assertEqual(validate_username(name), name)

    def test_invalid(self):
        for name in ("", "A" * 31, "user name", "user/name", "user@x",
                     "usuário", "user!", "../etc", None, 123):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_username(name)  # type: ignore[arg-type]


class TestSites(unittest.TestCase):
    def test_default_sites_have_username_placeholder(self):
        self.assertGreaterEqual(len(DEFAULT_SITES), 10)
        for site in DEFAULT_SITES:
            self.assertIn("{username}", site.url_template)

    def test_profile_url_quotes_username(self):
        site = Site("X", "https://x.example/{username}")
        self.assertEqual(site.profile_url("a.b-c_d1"), "https://x.example/a.b-c_d1")

    def test_site_rejects_bad_template_and_method(self):
        with self.assertRaises(ValueError):
            Site("Bad", "https://x.example/no-placeholder")
        with self.assertRaises(ValueError):
            Site("Bad", "https://x.example/{username}", method="POST")

    def test_filter_only_known(self):
        known = filter_sites(SITES, only_known=True)
        self.assertEqual([s.name for s in known], ["Alpha", "Beta"])

    def test_filter_allowlist(self):
        self.assertEqual(
            [s.name for s in filter_sites(SITES, allowlist=["gamma", "Alpha"])],
            ["Alpha", "Gamma"],
        )

    def test_filter_allowlist_unknown_rejected(self):
        with self.assertRaises(ValueError):
            filter_sites(SITES, allowlist=["Nope"])

    def test_filter_empty_after_filtering(self):
        with self.assertRaises(ValueError):
            filter_sites(SITES, allowlist=[])

    def test_load_sites_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            path.write_text(
                json.dumps([{"name": "Demo", "url_template": "https://d.example/{username}"}]),
                encoding="utf-8",
            )
            sites = load_sites(path)
            self.assertEqual(len(sites), 1)
            self.assertEqual(sites[0].name, "Demo")

    def test_load_sites_rejects_bad_json_and_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_sites(bad)
            dup = Path(tmp) / "dup.json"
            dup.write_text(json.dumps([
                {"name": "A", "url_template": "https://a.example/{username}"},
                {"name": "a", "url_template": "https://a.example/{username}"},
            ]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_sites(dup)
            missing = Path(tmp) / "nope.json"
            with self.assertRaises(ValueError):
                load_sites(missing)


class TestInterpret(unittest.TestCase):
    def test_status_mapping(self):
        site = SITES[0]
        self.assertTrue(interpret(site, 200, None))
        self.assertFalse(interpret(site, 404, None))
        self.assertIsNone(interpret(site, 403, None))
        self.assertIsNone(interpret(site, 429, None))
        self.assertIsNone(interpret(site, 301, None))
        self.assertIsNone(interpret(site, 500, None))
        self.assertIsNone(interpret(site, None, "TimeoutError: timed out"))
        self.assertIsNone(interpret(site, 200, "some error"))


class TestChecker(unittest.TestCase):
    def test_check_username_found_notfound_unknown(self):
        fetcher = fake_fetcher_factory({"Alpha": 200, "Beta": 404, "Gamma": 403})
        results = check_username("Sampaio12", SITES, fetcher=fetcher, rate_limit_seconds=0)
        by_site = {r.site: r for r in results}
        self.assertTrue(by_site["Alpha"].exists)
        self.assertFalse(by_site["Beta"].exists)
        self.assertIsNone(by_site["Gamma"].exists)
        self.assertEqual(by_site["Alpha"].status_code, 200)
        # Sorted by site name, stable regardless of thread order.
        self.assertEqual([r.site for r in results], ["Alpha", "Beta", "Gamma"])

    def test_check_username_rejects_bad_username_and_empty_sites(self):
        with self.assertRaises(ValueError):
            check_username("bad name!", SITES, fetcher=demo_fetcher)
        with self.assertRaises(ValueError):
            check_username("Sampaio12", [], fetcher=demo_fetcher)
        with self.assertRaises(ValueError):
            check_username("Sampaio12", SITES, max_workers=0, fetcher=demo_fetcher)
        with self.assertRaises(ValueError):
            check_username("Sampaio12", SITES, timeout=0, fetcher=demo_fetcher)

    def test_transport_error_becomes_unknown_not_crash(self):
        fetcher = fake_fetcher_factory({"Alpha": TimeoutError("timed out")})
        results = check_username("Sampaio12", SITES[:1], fetcher=fetcher, rate_limit_seconds=0)
        self.assertIsNone(results[0].exists)
        self.assertIsNone(results[0].status_code)
        self.assertIn("TimeoutError", results[0].error)

    def test_fetcher_receives_profile_url_and_timeout(self):
        calls = []
        check_site(SITES[0], "Sampaio12", timeout=7.5,
                   fetcher=fake_fetcher_factory({"Alpha": 200}, calls),
                   rate_limiter=RateLimiter(0))
        self.assertEqual(calls, [("Alpha", "https://alpha.example/Sampaio12")])

    def test_demo_fetcher_is_deterministic_and_offline(self):
        for site in DEFAULT_SITES:
            first = demo_fetcher(site, site.profile_url("Sampaio12"), 10)
            second = demo_fetcher(site, site.profile_url("Sampaio12"), 10)
            self.assertEqual(first, second)
            self.assertIn(first, (200, 404))
        found = [s.name for s in DEFAULT_SITES if demo_fetcher(s, "", 10) == 200]
        self.assertEqual(found, ["GitHub", "GitLab", "Dev.to", "Stack Overflow"])

    def test_summarize(self):
        results = check_username("Sampaio12", SITES,
                                 fetcher=fake_fetcher_factory({"Alpha": 200}),
                                 rate_limit_seconds=0)
        self.assertEqual(summarize(results), {"checked": 3, "found": 1, "not_found": 2, "unknown": 0})

    def test_rate_limiter_enforces_interval(self):
        import time
        limiter = RateLimiter(0.2)
        start = time.monotonic()
        limiter.wait("Alpha")
        limiter.wait("Alpha")
        self.assertGreaterEqual(time.monotonic() - start, 0.19)


class LocalServerTestCase(unittest.TestCase):
    """Real HTTP against a local server only — proves the default fetcher."""

    @classmethod
    def setUpClass(cls):
        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                path = self.path.split("?")[0]
                if path.startswith("/exists"):
                    self.send_response(200)
                elif path.startswith("/missing"):
                    self.send_response(404)
                elif path.startswith("/redirect"):
                    self.send_response(301)
                    self.send_header("Location", "/exists")
                else:
                    self.send_response(403)
                self.end_headers()

            def do_GET(self):
                self.do_HEAD()

            def log_message(self, *args):
                pass

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_default_fetcher_status_codes(self):
        base = f"http://127.0.0.1:{self.port}"
        for path, expected in (("/exists", 200), ("/missing", 404), ("/other", 403)):
            site = Site("Local", base + path + "/{username}")
            self.assertEqual(default_fetcher(site, site.profile_url("x"), 5), expected)

    def test_default_fetcher_does_not_follow_redirects(self):
        base = f"http://127.0.0.1:{self.port}"
        site = Site("Local", base + "/redirect?u={username}")
        self.assertEqual(default_fetcher(site, site.profile_url("x"), 5), 301)


class TestAuditLog(unittest.TestCase):
    def test_hash_chain_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp) / "audit.jsonl")
            first = log.append({"event": "run", "username": "Sampaio12"})
            second = log.append({"event": "run", "username": "Sampaio12"})
            self.assertEqual(first["prev_hash"], "0" * 64)
            self.assertEqual(second["prev_hash"], first["hash"])
            self.assertEqual(len(first["hash"]), 64)
            ok, message = log.verify()
            self.assertTrue(ok, message)
            self.assertIn("2 entries", message)

    def test_verify_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path)
            log.append({"event": "run"})
            log.append({"event": "run"})
            lines = path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[0])
            tampered["event"] = "forged"
            lines[0] = json.dumps(tampered, sort_keys=True)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok, _ = AuditLog(path).verify()
            self.assertFalse(ok)

    def test_verify_empty_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, message = AuditLog(Path(tmp) / "audit.jsonl").verify()
            self.assertTrue(ok)
            self.assertIn("0 entries", message)


class TestReportsAndCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = Path(self.tmp.name) / "audit.jsonl"

    def _run_cli(self, *args):
        return main([*args, "--audit-log", str(self.audit)])

    def test_format_text_and_json(self):
        results = check_username("Sampaio12", SITES,
                                 fetcher=fake_fetcher_factory({"Alpha": 200}),
                                 rate_limit_seconds=0)
        summary = summarize(results)
        text = format_text("Sampaio12", results, summary)
        self.assertIn("FOUND", text)
        self.assertIn("Sampaio12", text)
        self.assertIn("Defensive use only", text)
        report = json.loads(format_json("Sampaio12", results, summary))
        self.assertEqual(report["username"], "Sampaio12")
        self.assertTrue(report["defensive_use_only"])
        self.assertEqual(report["summary"], summary)
        self.assertEqual(len(report["results"]), 3)

    def test_cli_demo_writes_report_and_audit(self):
        out = Path(self.tmp.name) / "report.json"
        code = self._run_cli("Sampaio12", "--demo", "--format", "json", "--out", str(out))
        self.assertEqual(code, 0)
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["username"], "Sampaio12")
        self.assertEqual(report["summary"]["checked"], len(DEFAULT_SITES))
        ok, _ = AuditLog(self.audit).verify()
        self.assertTrue(ok)
        entries = AuditLog(self.audit).entries()
        self.assertEqual(entries[0]["mode"], "demo")
        self.assertEqual(entries[0]["username"], "Sampaio12")

    def test_cli_demo_only_known_sites(self):
        out = Path(self.tmp.name) / "report.txt"
        code = self._run_cli("Sampaio12", "--demo", "--only-known-sites", "--out", str(out))
        self.assertEqual(code, 0)
        text = out.read_text(encoding="utf-8")
        self.assertNotIn("TikTok", text)
        self.assertIn("GitHub", text)

    def test_cli_live_requires_confirmation(self):
        # No --confirm-own-account and no --demo: refuse, no network.
        self.assertEqual(self._run_cli("Sampaio12"), 2)

    def test_cli_rejects_invalid_username(self):
        self.assertEqual(self._run_cli("bad name!", "--demo"), 2)

    def test_cli_custom_sites_file(self):
        sites_file = Path(self.tmp.name) / "sites.json"
        sites_file.write_text(json.dumps([
            {"name": "Alpha", "url_template": "https://alpha.example/{username}"},
        ]), encoding="utf-8")
        out = Path(self.tmp.name) / "report.txt"
        code = self._run_cli("Sampaio12", "--demo", "--sites", str(sites_file),
                             "--out", str(out))
        self.assertEqual(code, 0)
        self.assertIn("Alpha", out.read_text(encoding="utf-8"))

    def test_cli_no_audit_log_flag(self):
        code = self._run_cli("Sampaio12", "--demo", "--no-audit-log")
        self.assertEqual(code, 0)
        self.assertFalse(self.audit.exists())


if __name__ == "__main__":
    unittest.main()
