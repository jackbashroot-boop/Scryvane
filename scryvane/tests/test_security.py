"""Security-layer unit tests (stdlib unittest — no pytest required)."""

from __future__ import annotations

import sys
from pathlib import Path
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.core.security import (  # noqa: E402
    HostGuard,
    RateLimiter,
    SecurityError,
    SessionManager,
    sanitize_text,
    validate_argv_token,
    validate_identifier,
    validate_keyword,
)


class TestValidators(unittest.TestCase):
    def test_identifier_accepts_valid(self):
        self.assertEqual(validate_identifier("astracradle"), "astracradle")
        self.assertEqual(validate_identifier("help-topic"), "help-topic")
        self.assertEqual(validate_identifier("a1_b2"), "a1_b2")

    def test_identifier_rejects_injection(self):
        for bad in [
            "astracradle; rm -rf /",
            "../etc/passwd",
            "AstraCradle",            # uppercase
            "foo$(reboot)",
            "foo`id`",
            "foo|bar",
            "",
            "a" * 65,
            "foo\nbar",
            "foo\x00bar",
            "-leading-dash",
        ]:
            with self.assertRaises(SecurityError, msg=bad):
                validate_identifier(bad)

    def test_argv_token(self):
        self.assertEqual(validate_argv_token("--diagnose"), "--diagnose")
        self.assertEqual(validate_argv_token("-V"), "-V")
        self.assertEqual(validate_argv_token("--Full-Flag2"), "--Full-Flag2")
        for bad in ["--foo;id", "--foo --bar", "-x=y", "--", "--foo\n", "--foo$", "-a b"]:
            with self.assertRaises(SecurityError, msg=bad):
                validate_argv_token(bad)

    def test_keyword_strips_and_rejects_meta(self):
        self.assertEqual(validate_keyword("  boot  "), "boot")
        self.assertEqual(validate_keyword("win32 x64"), "win32 x64")
        for bad in [
            "boot;rm -rf /",
            "boot && reboot",
            "$(id)",
            "a|b",
            "a`b`",
            "a\nb",          # newline not in allowed set
            "<script>",
            "x" * 97,
        ]:
            with self.assertRaises(SecurityError, msg=bad):
                validate_keyword(bad)

    def test_sanitize_strips_ansi_and_controls(self):
        evil = "\x1b[31mRED\x1b[0m\x07\x00tail"
        cleaned = sanitize_text(evil)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertIn("RED", cleaned)
        self.assertIn("tail", cleaned)

    def test_sanitize_length_cap(self):
        with self.assertRaises(SecurityError):
            sanitize_text("A" * 300, max_chars=256)


class TestSessionManager(unittest.TestCase):
    def test_issue_and_verify(self):
        sm = SessionManager()
        tok = sm.issue()
        self.assertTrue(sm.verify(tok))
        self.assertFalse(sm.verify("wrong-token"))
        self.assertFalse(sm.verify(None))
        self.assertFalse(sm.verify(""))

    def test_concurrent_issue(self):
        sm = SessionManager()
        tokens = []
        lock = threading.Lock()

        def worker():
            t = sm.issue()
            with lock:
                tokens.append(t)

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(tokens), len(set(tokens)), "tokens must be unique")
        # The 4-session cap intentionally evicts old tokens under a storm —
        # a fresh token must always verify.
        self.assertTrue(sm.verify(sm.issue()))

    def test_session_cap_evicts_oldest(self):
        from scryvane.core.security import MAX_SESSIONS
        sm = SessionManager()
        first = sm.issue()
        for _ in range(MAX_SESSIONS + 3):
            sm.issue()
        # Past the cap the oldest token must be gone, fresh ones alive.
        self.assertFalse(sm.verify(first))
        self.assertTrue(sm.verify(sm.issue()))


class TestRateLimiter(unittest.TestCase):
    def test_burst_then_block(self):
        rl = RateLimiter(rate=0.001, burst=5)
        ip = "10.0.0.1"
        results = [rl.allow(ip) for _ in range(8)]
        self.assertEqual(results[:5], [True] * 5)
        self.assertEqual(results[5:], [False] * 3)

    def test_recovery_over_time(self):
        rl = RateLimiter(rate=100.0, burst=1)
        self.assertTrue(rl.allow("x"))
        self.assertFalse(rl.allow("x"))
        time.sleep(0.05)   # 100/s → ~5 tokens back
        self.assertTrue(rl.allow("x"))

    def test_ips_independent(self):
        rl = RateLimiter(rate=0.001, burst=2)
        self.assertTrue(rl.allow("a"))
        self.assertTrue(rl.allow("a"))
        self.assertFalse(rl.allow("a"))
        self.assertTrue(rl.allow("b"))


class TestHostGuard(unittest.TestCase):
    def setUp(self):
        self.g = HostGuard(extra_hosts="dashboard.local,.preview.example")

    def test_hosts(self):
        self.assertTrue(self.g.host_ok("localhost:8787"))
        self.assertTrue(self.g.host_ok("127.0.0.1:80"))
        self.assertTrue(self.g.host_ok("foo.e2b.app:443"))
        self.assertTrue(self.g.host_ok("dashboard.local"))
        self.assertTrue(self.g.host_ok("x.preview.example"))
        self.assertFalse(self.g.host_ok("evil.com"))
        self.assertFalse(self.g.host_ok("evil.e2b.app.evil.com"))
        self.assertFalse(self.g.host_ok(None))
        self.assertFalse(self.g.host_ok(""))

    def test_origin(self):
        self.assertTrue(self.g.origin_ok(None, "localhost:8787"))
        self.assertTrue(self.g.origin_ok("http://localhost:8787", "localhost:8787"))
        self.assertTrue(self.g.origin_ok("null", "foo.e2b.app"))  # opaque + token
        self.assertFalse(self.g.origin_ok("http://evil.com", "localhost:8787"))
        self.assertFalse(self.g.origin_ok("http://localhost:9999", "localhost:8787"))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestSessionCap(unittest.TestCase):
    """The cap must bound tokens without evicting a busy consumer's session."""

    def test_cap_is_generous_and_enforced(self):
        from scryvane.core.security import MAX_SESSIONS, SessionManager
        self.assertGreaterEqual(MAX_SESSIONS, 24,
                                "cap must tolerate browser + harness + swarm")
        sm = SessionManager()
        toks = [sm.issue() for _ in range(MAX_SESSIONS)]
        self.assertTrue(all(sm.verify(t) for t in toks))
        newest = sm.issue()
        self.assertTrue(sm.verify(newest))
        self.assertFalse(sm.verify(toks[0]), "oldest must be evicted at the cap")
        self.assertEqual(len(sm._tokens), MAX_SESSIONS)  # noqa: SLF001


class TestSurrogatePoisoning(unittest.TestCase):
    """F-14 (fuzzing): a lone surrogate must never poison a JSON response."""

    def test_scrub_unicode(self):
        from scryvane.core.security import scrub_unicode
        dirty = "ok \ud800 mid \udfff!"
        clean = scrub_unicode(dirty)
        clean.encode("utf-8")          # must not raise
        self.assertNotIn("\ud800", clean)
        self.assertIn("\ufffd", clean)

    def test_sanitize_text_strips_surrogates(self):
        from scryvane.core.security import sanitize_text
        out = sanitize_text("help \ud800", 64)
        out.encode("utf-8")
        self.assertTrue(out.startswith("help"))

    def test_audit_log_survives_surrogate(self):
        import json

        from scryvane.core.security import AuditLog
        log = AuditLog()
        log.record("x", "bad \ud800 detail")
        json.dumps({"events": log.recent()}, ensure_ascii=False).encode("utf-8")

    def test_json_encoder_never_raises(self):
        from scryvane.core.server import _json
        status, body, ctype = _json({"v": "a\ud800b"})
        self.assertEqual(status, 200)
        self.assertIn("json", ctype)
        body.decode("utf-8")
