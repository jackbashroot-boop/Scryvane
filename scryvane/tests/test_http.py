"""HTTP-layer tests — auth, host/origin, traversal, body caps, confirm flow.

Spins a real server on an ephemeral port inside the test process.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.core import server as srv  # noqa: E402
from scryvane.tests import requires_astra  # noqa: E402

PORT = 8791
BASE = f"http://127.0.0.1:{PORT}"
_httpd = None
_token = ""


def _request(path, *, method="GET", body=None, token=None, headers=None, raw_body=None):
    url = BASE + path
    data = None
    if raw_body is not None:
        data = raw_body
    elif body is not None:
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("X-Scryvane-Token", token)
    if body is not None or raw_body is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def _get_token():
    status, body, _ = _request("/")
    html = body.decode()
    marker = 'name="scryvane-token" content="'
    i = html.index(marker) + len(marker)
    return html[i:html.index('"', i)]


def setUpModule():
    global _httpd, _token
    _httpd = srv.make_server("127.0.0.1", PORT)
    t = threading.Thread(target=_httpd.serve_forever, daemon=True)
    t.start()
    _token = _get_token()


def tearDownModule():
    _httpd.shutdown()
    _httpd.server_close()


class TestAuth(unittest.TestCase):
    def test_page_embeds_token(self):
        status, body, headers = _request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"scryvane-token", body)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))

    def test_api_without_token_401(self):
        for path in ("/api/status", "/api/modules", "/api/actions",
                     "/api/tasks", "/api/audit", "/api/feeds"):
            status, _, _ = _request(path)
            self.assertEqual(status, 401, path)

    def test_post_without_token_401(self):
        status, _, _ = _request("/api/command", method="POST",
                                body={"command": "help"})
        self.assertEqual(status, 401)

    def test_bad_token_401(self):
        status, _, _ = _request("/api/status", token="not-a-real-token")
        self.assertEqual(status, 401)

    def test_no_cors_headers_leak(self):
        _, _, headers = _request("/api/status", token=_token)
        for h in headers:
            self.assertNotIn("access-control", h.lower(), h)


class TestHostOrigin(unittest.TestCase):
    def test_evil_host_403(self):
        status, _, _ = _request("/", headers={"Host": "evil.com"})
        self.assertEqual(status, 403)

    def test_evil_origin_403(self):
        status, _, _ = _request(
            "/api/command", method="POST", body={"command": "help"},
            token=_token, headers={"Origin": "https://evil.com"},
        )
        self.assertEqual(status, 403)

    def test_matching_origin_ok(self):
        status, _, _ = _request(
            "/api/command", method="POST", body={"command": "version"},
            token=_token, headers={"Origin": f"http://127.0.0.1:{PORT}"},
        )
        self.assertEqual(status, 200)

    def test_missing_host_403(self):
        # urllib always sends Host; craft via header override is rejected by
        # http.client as duplicate — simulate by empty-string host instead.
        status, _, _ = _request("/", headers={"Host": ""})
        self.assertIn(status, (400, 403))


class TestStaticHardening(unittest.TestCase):
    def test_traversal_blocked(self):
        for path in (
            "/../scryvane/core/server.py",
            "/art/../web/index.html",
            "/art/%2e%2e/web/app.js",
            "/style.css/../app.js",
            "/art/..%2f..%2fetc%2fpasswd",
        ):
            status, _, _ = _request(path)
            self.assertIn(status, (404, 400), path)

    def test_unknown_extension_blocked(self):
        status, _, _ = _request("/art/scryvane-hero-4k.png.sh")
        self.assertEqual(status, 404)

    def test_static_ok(self):
        for path in ("/style.css", "/app.js", "/favicon.svg",
                     "/art/scryvane-hero-4k.png"):
            status, _, _ = _request(path)
            self.assertEqual(status, 200, path)


class TestInputLimits(unittest.TestCase):
    def test_oversized_body_413(self):
        status, _, _ = _request(
            "/api/command", method="POST", token=_token,
            raw_body=b'{"command":"' + b"A" * (70 * 1024) + b'"}',
        )
        self.assertEqual(status, 413)

    def test_malformed_json_400(self):
        status, _, _ = _request(
            "/api/command", method="POST", token=_token,
            raw_body=b"{not json",
        )
        self.assertEqual(status, 400)

    def test_non_object_json_400(self):
        status, _, _ = _request(
            "/api/command", method="POST", token=_token,
            raw_body=b"[1,2,3]",
        )
        self.assertEqual(status, 400)

    def test_overlong_command_rejected(self):
        """F-11: rejected semantically (ok:false), exactly like any bad verb."""
        status, body, _ = _request(
            "/api/command", method="POST", token=_token,
            body={"command": "help " + "A" * 600},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertFalse(data["ok"])
        self.assertIn("error", data["lines"][0])

    def test_wrong_types_rejected(self):
        for payload in (
            {"command": 123},
            {"command": ["help"]},
            {"action_id": ["a"]},
            {"action_id": "astracradle.diagnose", "args": ["x"]},
            {"action_id": "astracradle.diagnose", "args": {"k": 1}},
            {"action_id": "astracradle.diagnose", "args": {"k": "v", "k2": {"n": 1}}},
        ):
            status, _, _ = _request("/api/command" if "command" in payload
                                    else "/api/execute",
                                    method="POST", token=_token, body=payload)
            self.assertEqual(status, 400, payload)

    def test_action_id_injection_rejected(self):
        for bad in [
            "astracradle.diagnose;id",
            "astracradle.diagnose --evil",
            "ASTRACRADLE.diagnose",
            "astracradle/diagnose",
            "../../diagnose",
            "astracradle.diagnose\x00",
        ]:
            status, _, _ = _request(
                "/api/execute", method="POST", token=_token,
                body={"action_id": bad},
            )
            self.assertEqual(status, 400, repr(bad))


class TestExecuteFlows(unittest.TestCase):
    @requires_astra

    def test_read_action_runs(self):
        status, body, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.widget-status"},
        )
        self.assertEqual(status, 200)
        task = json.loads(body)["task"]
        # wait for completion
        import time
        for _ in range(60):
            _, b, _ = _request(f"/api/tasks/{task['id']}", token=_token)
            t = json.loads(b)["task"]
            if t["status"] != "running":
                break
            time.sleep(0.25)
        self.assertEqual(t["status"], "done")
        self.assertIn("percentage", t["stdout"])

    @requires_astra

    def test_confirm_two_step(self):
        # step 1
        status, body, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.bufferbloat-test"},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["needs_confirm"])
        tok = data["confirm_token"]
        # replay with wrong action → mismatch/invalid
        status2, _, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.self-check", "confirm_token": tok},
        )
        self.assertEqual(status2, 403)
        # garbage token → 403
        status3, _, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.bufferbloat-test",
                  "confirm_token": "garbage"},
        )
        self.assertEqual(status3, 403)
        # consume for real — but cancel before it runs heavy network test:
        # bufferbloat will spawn; we accept it (sandbox has network) — instead
        # use a cheaper confirm action for consumption test:
        status4, body4, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.self-check"},
        )
        data4 = json.loads(body4)
        self.assertTrue(data4["needs_confirm"])
        status5, body5, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.self-check",
                  "confirm_token": data4["confirm_token"]},
        )
        self.assertEqual(status5, 200)
        tid = json.loads(body5)["task"]["id"]
        # replay same confirm token → must fail
        status6, _, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.self-check",
                  "confirm_token": data4["confirm_token"]},
        )
        self.assertEqual(status6, 403)
        # cleanup: cancel the spawned self-check
        _request("/api/cancel", method="POST", token=_token,
                 body={"task_id": tid})

    @requires_astra

    def test_confirm_survives_cooldown(self):
        """F-10: a cooling action must NOT burn the single-use confirm.

        The cooldown is checked before take_confirm — otherwise the user's
        confirmation is consumed by a 429 and they must re-challenge for
        nothing (found by swarm agent a11: all spends returned 403 after a
        concurrent run set the cooldown).
        """
        import time as _t
        status, body, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.self-check"},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["needs_confirm"])
        tok = data["confirm_token"]
        # force the action into cooldown (as a just-finished run would)
        srv.RUNNER._cooldowns["astracradle.self-check"] = _t.time()
        try:
            # spend while cooling → 429, confirm must be PRESERVED
            status2, _, _ = _request(
                "/api/execute", method="POST", token=_token,
                body={"action_id": "astracradle.self-check",
                      "confirm_token": tok},
            )
            self.assertEqual(status2, 429)
            # cooldown over → the SAME confirm must still be spendable
            srv.RUNNER._cooldowns.pop("astracradle.self-check", None)
            status3, body3, _ = _request(
                "/api/execute", method="POST", token=_token,
                body={"action_id": "astracradle.self-check",
                      "confirm_token": tok},
            )
            self.assertEqual(status3, 200)
            tid = json.loads(body3)["task"]["id"]
            _request("/api/cancel", method="POST", token=_token,
                     body={"task_id": tid})
        finally:
            srv.RUNNER._cooldowns.pop("astracradle.self-check", None)

    def test_blocked_execute_403(self):
        status, body, _ = _request(
            "/api/execute", method="POST", token=_token,
            body={"action_id": "astracradle.uninstall"},
        )
        self.assertEqual(status, 403)

    def test_command_endpoint(self):
        status, body, _ = _request(
            "/api/command", method="POST", token=_token,
            body={"command": "status"},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["ok"])

    def test_command_injection_rejected(self):
        for cmd in (
            "run astracradle.help-topic keyword=boot;reboot",
            "run astracradle.help-topic keyword=$(id)",
            "run astracradle.lookup-pid target=`id`",
            "run astracradle.diagnose k=1;cat /etc/passwd",
        ):
            status, body, _ = _request(
                "/api/command", method="POST", token=_token,
                body={"command": cmd},
            )
            self.assertEqual(status, 200, cmd)   # handled, not crashed
            data = json.loads(body)
            self.assertFalse(data["ok"], cmd)    # rejected by parser

    def test_unknown_task_404(self):
        status, _, _ = _request("/api/tasks/deadbeef0000", token=_token)
        self.assertEqual(status, 404)

    def test_cancel_unknown_task(self):
        status, body, _ = _request(
            "/api/cancel", method="POST", token=_token,
            body={"task_id": "deadbeef0000"},
        )
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["cancelled"])


class TestPeerAbortNoise(unittest.TestCase):
    """S4: client aborts must not emit per-request tracebacks (log flood)."""

    def _abort(self, payload: bytes) -> str:
        import contextlib
        import socket
        import struct
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
            try:
                s.sendall(payload)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack("ii", 1, 0))   # RST on close
            finally:
                s.close()
            import time as _t
            _t.sleep(0.35)   # let the handler thread observe the abort
        return buf.getvalue()

    def test_rst_mid_request_is_silent(self):
        noise = self._abort(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # no CRLFCRLF
        self.assertNotIn("Traceback", noise, noise[:400])
        self.assertNotIn("ConnectionResetError", noise, noise[:400])

    def test_rst_on_garbage_line_is_silent(self):
        noise = self._abort(b"\x00\x01\x02 garbage\r\n")
        self.assertNotIn("Traceback", noise, noise[:400])

    def test_server_still_alive_after_aborts(self):
        self._abort(b"GET / HTTP/1.1\r\n")
        status, _, _ = _request("/")
        self.assertEqual(status, 200)


class TestStaticFindings(unittest.TestCase):
    """Regression tests for static-review findings S2 and S3."""

    def test_s2_deep_nesting_is_400(self):
        """S2: RecursionError inside json.loads must answer 400, not 500."""
        depth = 20000
        raw = b'{"command":' + b"[" * depth + b"]" * depth + b"}"
        status, body, _ = _request("/api/command", method="POST",
                                   token=_token, raw_body=raw)
        self.assertEqual(status, 400, body[:200])
        self.assertNotIn(b"Traceback", body)

    def test_s2_deep_object_nesting_is_400(self):
        depth = 2000   # deep enough to break json.loads, under body cap
        raw = b'{"a":' + b'{"a":' * depth + b"1" + b"}" * depth + b"}"
        status, body, _ = _request("/api/execute", method="POST",
                                   token=_token, raw_body=raw)
        self.assertEqual(status, 400, body[:200])

    def test_s3_stalled_body_times_out_cleanly(self):
        """S3: a peer that stalls mid-body gets a clean 408, not a traceback."""
        import contextlib
        import socket
        import time as _t

        old = srv.ScryvaneHandler.timeout
        srv.ScryvaneHandler.timeout = 1
        buf = io.StringIO()
        # drain the pre-auth bucket so the request reaches the body reader
        for lim in (srv.PREAUTH_LIMIT, srv.AUTHED_POST_LIMIT, srv.STATIC_LIMIT):
            lim._buckets.clear()  # noqa: SLF001
        try:
            with contextlib.redirect_stderr(buf):
                s = socket.create_connection(("127.0.0.1", PORT), timeout=8)
                # authenticated (auth is checked before the body): this must
                # reach the body reader and time out there — the S3 path
                s.sendall(b"POST /api/command HTTP/1.1\r\n"
                          b"Host: 127.0.0.1\r\n"
                          b"Content-Type: application/json\r\n"
                          + b"X-Scryvane-Token: " + _token.encode() + b"\r\n"
                          b"Content-Length: 40\r\n\r\n")
                # send only part of the promised body, then stall
                s.sendall(b'{"command":"hel')
                _t.sleep(1.6)
                s.settimeout(6)
                got = b""
                try:
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        got += chunk
                except Exception:
                    pass
                s.close()
            self.assertIn(b"408", got.split(b"\r\n")[0] if got else b"", got[:200])
            self.assertNotIn("Traceback", buf.getvalue(), buf.getvalue()[:300])
        finally:
            srv.ScryvaneHandler.timeout = old

    def test_server_alive_after_stalled_body(self):
        for lim in (srv.PREAUTH_LIMIT, srv.STATIC_LIMIT):
            lim._buckets.clear()  # noqa: SLF001
        status, _, _ = _request("/")
        self.assertEqual(status, 200)


class TestRateLimit(unittest.TestCase):
    def test_flood_triggers_429(self):
        got_429 = False
        for i in range(80):
            status, _, _ = _request(
                "/api/status", token=_token if i % 2 else "bad",
            )
            if status == 429:
                got_429 = True
                break
        self.assertTrue(got_429, "flood must eventually hit 429")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestUniformErrors(unittest.TestCase):
    """F-12 (fuzzing): refusals must be JSON with the hardening headers."""

    def test_unsupported_methods_are_json_405(self):
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"):
            status, body, headers = _request("/api/status", method=method,
                                             token=_token)
            self.assertEqual(status, 405, method)
            self.assertIn("application/json", headers.get("Content-Type", ""),
                          method)
            self.assertIn(b"method not allowed", body, method)
            self.assertIn("default-src 'self'",
                          headers.get("Content-Security-Policy", ""), method)
            self.assertIn("GET", headers.get("Allow", ""), method)

    def test_garbage_request_line_is_json_not_html(self):
        import socket
        s = socket.create_connection(("127.0.0.1", PORT), timeout=6)
        try:
            s.sendall(b"NONSENSE / HTTP/9.9\r\n\r\n")
            s.settimeout(6)
            raw = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            except Exception:
                pass
        finally:
            s.close()
        self.assertIn(b"HTTP/1.1", raw)
        self.assertNotIn(b"<html", raw.lower(), raw[:200])
        self.assertNotIn(b"<!DOCTYPE", raw.upper(), raw[:200])


class TestHttp09Refused(unittest.TestCase):
    """F-13 (boundary): HTTP/0.9 must be refused with real headers."""

    def _raw(self, blob: bytes) -> bytes:
        import socket
        s = socket.create_connection(("127.0.0.1", PORT), timeout=6)
        try:
            s.sendall(blob)
            s.settimeout(6)
            out = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    out += chunk
            except Exception:
                pass
            return out
        finally:
            s.close()

    def test_two_token_request_line_gets_a_real_status_line(self):
        raw = self._raw(b"GET  HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        self.assertTrue(raw.startswith(b"HTTP/1."), raw[:80])
        self.assertIn(b"505", raw.split(b"\r\n", 1)[0])
        self.assertIn(b"Content-Security-Policy", raw)

    def test_bare_http09_request_refused(self):
        raw = self._raw(b"GET /\r\n\r\n")
        self.assertTrue(raw.startswith(b"HTTP/1."), raw[:80])


class TestOriginStrictness(unittest.TestCase):
    """F-13b: an Origin is scheme://host[:port] — never a path or query."""

    def test_malformed_origins_rejected(self):
        for bad in (BASE + "/evil", BASE + "?x=1", "http:/evil", "file://"):
            status, _, _ = _request("/api/command", method="POST", token=_token,
                                    body={"command": "help"},
                                    headers={"Origin": bad})
            self.assertEqual(status, 403, bad)

    def test_exact_origin_accepted(self):
        status, _, _ = _request("/api/command", method="POST", token=_token,
                                body={"command": "help"},
                                headers={"Origin": BASE})
        self.assertEqual(status, 200)


class TestBurstAcceptance(unittest.TestCase):
    """Stress defect: default backlog of 5 reset simultaneous connections."""

    def test_backlog_is_generous(self):
        self.assertGreaterEqual(srv.ScryvaneServer.request_queue_size, 64)

    def test_sixty_simultaneous_connections_are_answered(self):
        import socket
        socks = []
        try:
            for _ in range(60):
                s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
                socks.append(s)
            answered = 0
            for s in socks:
                s.settimeout(10)
                s.sendall(b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Connection: close\r\n\r\n")
            for s in socks:
                try:
                    data = s.recv(200)
                except Exception:
                    data = b""
                if data.startswith(b"HTTP/1."):
                    answered += 1
            self.assertGreaterEqual(answered, 55,
                                    f"only {answered}/60 simultaneous "
                                    f"connections were answered")
        finally:
            for s in socks:
                try:
                    s.close()
                except Exception:
                    pass


class TestSurrogateRequest(unittest.TestCase):
    """F-14: one hostile request must not brick the audit endpoint."""

    def test_surrogate_does_not_poison_audit(self):
        status, body, _ = _request(
            "/api/command", method="POST", token=_token,
            raw_body=b'{"command":"help \\ud800"}')
        self.assertLess(status, 500, body[:120])
        status2, body2, _ = _request("/api/audit", token=_token)
        self.assertEqual(status2, 200, body2[:120])
        self.assertIn(b"events", body2)


class TestAssetCache(unittest.TestCase):
    """Performance work: cached, gzip-negotiated static delivery."""

    def test_repeat_requests_return_identical_bytes(self):
        a = _request("/style.css")
        b = _request("/style.css")
        self.assertEqual(a[0], 200)
        self.assertEqual(a[1], b[1])

    def test_gzip_negotiation(self):
        import gzip as _gz
        status, body, headers = _request("/app.js",
                                         headers={"Accept-Encoding": "gzip, deflate"})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Encoding"), "gzip")
        self.assertIn("Accept-Encoding", headers.get("Vary", ""))
        plain = _request("/app.js")[1]
        self.assertEqual(_gz.decompress(body), plain)
        self.assertLess(len(body), len(plain))

    def test_no_gzip_when_not_accepted(self):
        status, body, headers = _request("/app.js")
        self.assertEqual(status, 200)
        self.assertNotEqual(headers.get("Content-Encoding"), "gzip")

    def test_cache_revalidates_on_change(self):
        import os
        import tempfile

        from scryvane.core.server import ASSETS
        with tempfile.NamedTemporaryFile(suffix=".css", delete=False) as fh:
            fh.write(b"body{color:red}")
            path = fh.name
        try:
            first = ASSETS.get(path)
            self.assertEqual(first[0], b"body{color:red}")
            with open(path, "wb") as fh:
                fh.write(b"body{color:blue}")
            os.utime(path, (os.path.getatime(path), os.path.getmtime(path) + 5))
            second = ASSETS.get(path)
            self.assertEqual(second[0], b"body{color:blue}")
        finally:
            os.unlink(path)

    def test_cache_is_bounded(self):
        from scryvane.core.server import _AssetCache
        cache = _AssetCache()
        cache.MAX_BYTES = 4096
        import os
        import tempfile
        paths = []
        try:
            for i in range(6):
                with tempfile.NamedTemporaryFile(suffix=".js", delete=False) as fh:
                    fh.write(b"x" * 2048)
                    paths.append(fh.name)
                cache.get(paths[-1])
            self.assertLessEqual(cache._bytes, cache.MAX_BYTES,  # noqa: SLF001
                                 "cache must stay within its byte budget")
        finally:
            for p in paths:
                os.unlink(p)
