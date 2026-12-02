"""Scryvane HTTP server — stdlib `http.server`, single process.

Routes
------
GET  /                     index.html with embedded session token
GET  /style.css, /app.js   static assets (same-origin, strict CSP)
GET  /art/<file>           artwork (allowlisted extensions, no traversal)
GET  /api/status           telemetry snapshot + history
GET  /api/modules          module registry
GET  /api/actions          action catalog
GET  /api/tasks            task list
GET  /api/tasks/<id>       task detail incl. output
GET  /api/audit            recent security events
POST /api/execute          run action (token; two-step for confirm-risk)
POST /api/command          typed console command (token)
POST /api/cancel           cancel task (token)

Security posture (exercised by attacks/):
  * Host allowlist, Origin match, session token on every POST,
    per-IP rate limits, body caps, strict JSON schema-ish validation,
    no CORS, strict CSP, path-traversal-proof static serving,
    audit logging of every sensitive event.
"""

from __future__ import annotations

import gzip
import json
import mimetypes
import os
import signal
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from . import __app_name__, __version__
from .commands import CommandContext, parse_and_run
from .feeds import FeedManager, default_specs
from .registry import REGISTRY, PendingConfirm
from .runner import TaskRunner
from .security import (
    MAX_BODY_BYTES,
    AuditLog,
    HostGuard,
    RateLimiter,
    SecurityError,
    SessionManager,
    sanitize_text,
    validate_identifier,
)
from .telemetry import TelemetrySampler

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_DIR = os.path.join(PROJECT_DIR, "web")
ART_DIR = os.path.join(PROJECT_DIR, "art")

_STATIC_EXT = {".html", ".css", ".js", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".woff2"}

# Shared singletons
SESSIONS = SessionManager()
AUDIT = AuditLog()
HOST_GUARD = HostGuard(extra_hosts=os.environ.get("SCRYVANE_ALLOWED_HOSTS"))
# Layered rate limiting:
#   * unauthenticated API attempts are strictly capped per IP (anti-brute-force);
#   * authenticated traffic is capped per TOKEN with operator-grade headroom
#     (the token holder is the local owner — their UI polls must never be
#     starved by an unauthenticated flooder sharing their IP, e.g. via proxy).
PREAUTH_LIMIT = RateLimiter(rate=2.0, burst=10)        # per IP, bad/missing token
AUTHED_POST_LIMIT = RateLimiter(rate=20.0, burst=150)  # per token
AUTHED_GET_LIMIT = RateLimiter(rate=20.0, burst=100)   # per token
STATIC_LIMIT = RateLimiter(rate=10.0, burst=40)        # per IP, static assets
ISSUE_LIMIT = RateLimiter(rate=0.5, burst=10)          # per IP, token minting

SAMPLER = TelemetrySampler()
RUNNER = TaskRunner(project_dir=PROJECT_DIR)
FEEDS = FeedManager(RUNNER)

_CONFIRM_TTL_S = 90.0
_pending_confirm_token: str | None = None  # single-user: one pending at a time


def _client_ip(handler: BaseHTTPRequestHandler) -> str:
    return handler.client_address[0] if handler.client_address else "-"


def _json(data: Any, status: int = 200) -> tuple[int, bytes, str]:
    # errors="replace" is the last line of defense against unpaired surrogates
    # (F-14): a single one used to turn any response into a 500 forever.
    body = json.dumps(data, ensure_ascii=False).encode("utf-8", "replace")
    return status, body, "application/json; charset=utf-8"


def _build_command_context() -> CommandContext:
    def run(action_id: str, args: dict[str, str]) -> str:
        act = REGISTRY.get(action_id)
        if act.risk == "confirm":
            raise SecurityError(
                f"'{action_id}' needs confirmation — press its button in the UI "
                f"(two-step) or re-run with confirm"
            )
        if act.risk == "blocked":
            raise SecurityError("action is blocked by policy", 403)
        task = RUNNER.submit(action_id, args, source="command")
        AUDIT.record("command-run", f"{action_id} → {task.id}")
        return task.id

    return CommandContext(
        status=lambda: SAMPLER.snapshot(),
        modules=REGISTRY.list_modules,
        actions=REGISTRY.list_actions,
        run=run,
        tasks=RUNNER.list_tasks,
        cancel=RUNNER.cancel,
        audit=AUDIT.recent,
    )


COMMAND_CTX = _build_command_context()


class _AssetCache:
    """In-memory cache for static assets, revalidated by (mtime, size).

    The UI pulls four 3840x2160 PNGs (~1.9 MB each) plus CSS/JS on every load;
    reading them from disk per request was the biggest avoidable cost in the
    page path. Text assets are also kept gzipped, which cuts the first-paint
    payload by roughly 4x. Total memory is hard-capped (default 12 MB), so a
    bigger art folder can never grow the process without bound.
    """

    MAX_BYTES = 12 * 1024 * 1024
    COMPRESSIBLE = ("text/", "application/javascript", "image/svg+xml",
                    "application/manifest+json")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, int, bytes, str, bytes | None]] = {}
        self._bytes = 0

    def get(self, path: str) -> tuple[bytes, str, bytes | None] | None:
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (st.st_mtime, st.st_size)
        with self._lock:
            hit = self._entries.get(path)
            if hit and (hit[0], hit[1]) == key:
                return hit[2], hit[3], hit[4]
        try:
            with open(path, "rb") as fh:
                body = fh.read()
        except OSError:
            return None
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype == "application/javascript":
            ctype += "; charset=utf-8"
        packed = None
        if len(body) > 1024 and any(ctype.startswith(c)
                                    for c in self.COMPRESSIBLE):
            try:
                packed = gzip.compress(body, 6)
            except Exception:
                packed = None
        with self._lock:
            self._bytes -= (len(hit[2]) + (len(hit[4]) if hit[4] else 0)) if hit else 0
            if self._bytes + len(body) + (len(packed) if packed else 0) > self.MAX_BYTES:
                self._entries.clear()
                self._bytes = 0
            self._entries[path] = (*key, body, ctype, packed)
            self._bytes += len(body) + (len(packed) if packed else 0)
        return body, ctype, packed


ASSETS = _AssetCache()


def refresh_modules() -> dict:
    """Re-register every module adapter (called after a module update).

    "Reconnect" means: redo discovery, re-read the manifest, rebuild the action
    list, refresh versions/status — exactly what a restart would do for the
    modules, but without dropping the session or the port.
    """
    from ..modules import astracradle as _ac
    from ..modules import system as _sys_mod
    from ..modules import traceglass as _tg

    failures: list[str] = []
    for register in (_ac.register, _tg.register):
        try:
            register(force=True)
        except Exception as exc:      # a broken module must not kill the hub
            detail = f"{type(exc).__name__}: {exc}"
            failures.append(detail)
            AUDIT.record("module-reconnect-failed", detail)
    _sys_mod.register(version=__version__, force=True)
    mods = REGISTRY.list_modules()
    AUDIT.record("module-reconnect",
                 f"{len(mods)} module(s) re-registered"
                 + (f", {len(failures)} failed" if failures else ""))
    return {"modules": mods, "failures": failures}


def _updater_summary() -> dict:
    """Small, cheap slice of the updater state for the status poll.

    Deliberately not the full target list: /api/status is polled every second
    by the UI, so this returns cached values only (the updater refreshes them
    on its own schedule — no git call happens on the request path).
    """
    from .updater import get_updater

    try:
        st = get_updater().status()
    except Exception:  # pragma: no cover — never break the status endpoint
        return {"enabled": False, "running": False, "last_result": "unavailable"}
    targets = st.get("targets") or []
    behind = [t.get("name") for t in targets if t.get("state") == "behind"]
    return {
        "enabled": st.get("enabled", False),
        "running": st.get("running", False),
        "auto_restart": st.get("auto_restart", False),
        "current_head": st.get("current_head", ""),
        "booted_at": st.get("booted_at", 0.0),
        "last_check": st.get("last_check", 0.0),
        "last_result": st.get("last_result", ""),
        "restart_pending": st.get("restart_pending", False),
        "behind": behind,
        "targets": [{"name": t.get("name"), "state": t.get("state"),
                     "local": t.get("local", ""), "behind": t.get("behind", 0)}
                    for t in targets],
    }


class ScryvaneHandler(BaseHTTPRequestHandler):
    server_version = "Scryvane"
    sys_version = ""          # do not disclose Python version
    protocol_version = "HTTP/1.1"
    timeout = 30              # bound on stalled/slowloris connections

    # Silence default stderr logging (audit log is the real log).
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        pass

    # -- connection-level resilience (defect S4) --------------------------
    def handle_one_request(self) -> None:
        """Swallow peer-abort noise instead of dumping tracebacks.

        A hostile or impatient peer can RST mid-request; without this,
        BaseHTTPRequestHandler lets ConnectionResetError / BrokenPipeError /
        socket timeouts escape to socketserver, which prints a multi-line
        traceback for EVERY abort — an unauthenticated log-flood amplifier
        (and it looks like a crash to an operator). The audit log is the
        real record of what happened.
        """
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError,
                TimeoutError, OSError):
            self.close_connection = True

    # -- helpers ----------------------------------------------------------
    def _security_headers(self, ctype: str) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "frame-ancestors *; base-uri 'none'; form-action 'self'",
        )
        # Never cache anything: the HTML embeds a live session token.
        self.send_header("Cache-Control", "no-store")

    def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self._security_headers(ctype)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if getattr(self, "_head_only", False):
            return                      # HEAD: headers only, same guards run
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _fail(self, status: int, message: str) -> None:
        self._send(*_json({"error": message}, status))

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise SecurityError("missing body")
        if length > MAX_BODY_BYTES:
            raise SecurityError("body too large", 413)
        # S3: a peer that sends headers but stalls mid-body must not raise an
        # uncaught socket timeout (handler.timeout=30) — answer 408 instead.
        try:
            raw = self.rfile.read(length)
        except (TimeoutError, OSError):
            raise SecurityError("request body read timed out", 408)
        if raw is None or len(raw) < length:
            raise SecurityError("truncated body")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SecurityError("invalid JSON")
        except RecursionError:
            # S2: deeply nested JSON blows the C/py recursion limit inside
            # json.loads — a 400, never a 500/traceback.
            raise SecurityError("JSON nesting too deep")
        if not isinstance(data, dict):
            raise SecurityError("JSON object required")
        return data

    def _check_origin_host(self) -> None:
        # Request-smuggling defense: we ONLY speak Content-Length bodies.
        # A front proxy that understands Transfer-Encoding while we do not
        # (or vice versa) is a classic desync vector — reject outright.
        if self.headers.get("Transfer-Encoding"):
            AUDIT.record("te-reject", str(self.headers.get("Transfer-Encoding"))[:40],
                         _client_ip(self))
            raise SecurityError("Transfer-Encoding not supported", 400)
        host = self.headers.get("Host")
        if not HOST_GUARD.host_ok(host):
            AUDIT.record("host-reject", f"Host={host}", _client_ip(self))
            raise SecurityError("forbidden host", 403)
        origin = self.headers.get("Origin")
        if not HOST_GUARD.origin_ok(origin, host):
            AUDIT.record("origin-reject", f"Origin={origin}", _client_ip(self))
            raise SecurityError("forbidden origin", 403)

    def _require_token(self) -> None:
        token = self.headers.get("X-Scryvane-Token") or ""
        if not SESSIONS.verify(token):
            AUDIT.record("auth-fail", "bad/missing token", _client_ip(self))
            raise SecurityError("unauthorized", 401)

    def _limit(self, limiter: RateLimiter, ip: str, what: str) -> None:
        if not limiter.allow(ip):
            AUDIT.record("rate-limit", what, ip)
            raise SecurityError("rate limited", 429)

    # -- GET --------------------------------------------------------------
    # -- uniform, hardened error/refusal answers (defect F-12) -------------
    def send_error(self, code: int, message: str | None = None,
                   explain: str | None = None) -> None:
        """Every error answer stays JSON and keeps the security headers.

        BaseHTTPRequestHandler's stock error page is an HTML document with no
        CSP/nosniff and a verbose explanation — wrong for a JSON API and a
        slightly larger fingerprint. Found by the fuzzing stage.
        """
        short = {
            400: "bad request", 404: "not found", 405: "method not allowed",
            408: "request timeout", 413: "payload too large",
            414: "uri too long", 431: "request headers too large",
            501: "method not implemented", 505: "http version not supported",
        }.get(code, "error")
        try:
            self._send(*_json({"error": short}, code))
        except Exception:
            pass

    def parse_request(self) -> bool:
        """Refuse HTTP/0.9 (defect F-13, found by boundary probing).

        A two-token request line ("GET  HTTP/1.1", or a bare "GET /") makes
        BaseHTTPRequestHandler fall back to HTTP/0.9, where Python suppresses
        EVERY response header — clients then receive a naked JSON body with no
        status line. HTTP/0.9 also has no request headers, so it can never
        carry the session token: refuse it explicitly instead.
        """
        ok = super().parse_request()
        if ok and self.request_version == "HTTP/0.9":
            self.request_version = "HTTP/1.0"   # so headers are actually sent
            self.close_connection = True
            self._send(*_json({"error": "HTTP/0.9 not supported — use HTTP/1.1"},
                              505))
            return False
        return ok

    def _method_not_allowed(self) -> None:
        self._send(*_json({"error": "method not allowed"}, 405),
                   {"Allow": "GET, POST, HEAD"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_not_allowed  # noqa: N815
    do_TRACE = do_CONNECT = do_PROPFIND = _method_not_allowed  # noqa: N815

    def do_HEAD(self) -> None:  # noqa: N802
        """HEAD is answered without a body, but with the same guards."""
        self._head_only = True
        try:
            self.do_GET()
        finally:
            self._head_only = False

    def do_GET(self) -> None:  # noqa: N802
        ip = _client_ip(self)
        try:
            self._check_origin_host()
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                self._limit(ISSUE_LIMIT, ip, "page")
                self._serve_index()
                return

            if path.startswith("/api/"):
                # Token first: valid tokens get their own bucket; invalid /
                # missing tokens are capped per-IP before we even 401.
                if SESSIONS.verify(self.headers.get("X-Scryvane-Token") or ""):
                    key = (self.headers.get("X-Scryvane-Token") or "")[:16]
                    self._limit(AUTHED_GET_LIMIT, key, f"GET {path}")
                else:
                    self._limit(PREAUTH_LIMIT, ip, f"GET {path} (unauth)")
                self._route_api_get(path)
                return

            self._limit(STATIC_LIMIT, ip, "static")
            self._serve_static(path)
        except SecurityError as exc:
            self._fail(exc.status, str(exc))
        except Exception as exc:  # noqa: BLE001 — must never leak a traceback
            # Record WHAT broke (type + message, never the traceback) so an
            # operator can diagnose a 500 from the audit log.
            AUDIT.record("internal-error", f"GET {path}: {type(exc).__name__}: "
                                          f"{exc}"[:280], _client_ip(self))
            self._fail(500, "internal error")

    def _serve_index(self) -> None:
        index_path = os.path.join(WEB_DIR, "index.html")
        entry = ASSETS.get(index_path)
        if entry is None:
            self._fail(500, "index missing")
            return
        html = entry[0].decode("utf-8", "replace")
        token = SESSIONS.issue()
        html = html.replace("__SCRYVANE_TOKEN__", token)
        html = html.replace("__SCRYVANE_APP__", __app_name__)
        html = html.replace("__SCRYVANE_VERSION__", __version__)
        AUDIT.record("token-issued", "page load", _client_ip(self))
        self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")

    def _serve_static(self, path: str) -> None:
        # Strict allowlist mapping — no raw filesystem paths from the client.
        if path.startswith("/art/"):
            base, name = ART_DIR, path[len("/art/"):]
        elif path in ("/style.css", "/app.js", "/favicon.svg", "/manifest.webmanifest"):
            base, name = WEB_DIR, path.lstrip("/")
        else:
            self._fail(404, "not found")
            return

        # Reject traversal & odd names before touching the FS.
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", name):
            self._fail(404, "not found")
            return
        full = os.path.realpath(os.path.join(base, name))
        if not full.startswith(os.path.realpath(base) + os.sep):
            AUDIT.record("traversal-block", path, _client_ip(self))
            self._fail(404, "not found")
            return
        ext = os.path.splitext(full)[1].lower()
        if ext not in _STATIC_EXT:
            self._fail(404, "not found")
            return
        entry = ASSETS.get(full)
        if entry is None:
            self._fail(404, "not found")
            return
        body, ctype, packed = entry
        if packed and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            self._send(200, packed, ctype,
                       {"Content-Encoding": "gzip",
                        "Vary": "Accept-Encoding"})
        else:
            self._send(200, body, ctype, {"Vary": "Accept-Encoding"})

    def _route_api_get(self, path: str) -> None:
        # API GETs are token-gated too (data exfiltration defense).
        self._require_token()
        if path == "/api/status":
            snap = SAMPLER.snapshot()
            snap["running_tasks"] = RUNNER.running_count()
            snap["updater"] = _updater_summary()
            self._send(*_json(snap))
        elif path == "/api/modules":
            self._send(*_json({"modules": REGISTRY.list_modules()}))
        elif path == "/api/actions":
            self._send(*_json({"actions": REGISTRY.list_actions()}))
        elif path == "/api/tasks":
            self._send(*_json({"tasks": RUNNER.list_tasks()}))
        elif path.startswith("/api/tasks/"):
            tid = path.rsplit("/", 1)[-1]
            task = RUNNER.get_task(tid)
            self._send(*_json({"task": task.public()}))
        elif path == "/api/audit":
            self._send(*_json({"events": AUDIT.recent(80)}))
        elif path == "/api/feeds":
            self._send(*_json({"feeds": FEEDS.snapshot()}))
        else:
            self._fail(404, "unknown endpoint")

    # -- POST -------------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        ip = _client_ip(self)
        try:
            self._check_origin_host()
            token = self.headers.get("X-Scryvane-Token") or ""
            if SESSIONS.verify(token):
                self._limit(AUTHED_POST_LIMIT, token[:16], "POST")
            else:
                self._limit(PREAUTH_LIMIT, ip, "POST (unauth)")
                self._require_token()   # → 401
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_json()

            if path == "/api/execute":
                self._handle_execute(body, ip)
            elif path == "/api/command":
                self._handle_command(body, ip)
            elif path == "/api/reconnect":
                # Same code path the updater uses after a module checkout
                # changes: re-discover, re-read manifests, rebuild actions.
                payload = refresh_modules()   # records its own audit entry
                self._send(*_json({"ok": True, "modules": payload["modules"]}))
            elif path == "/api/cancel":
                self._handle_cancel(body, ip)
            else:
                self._fail(404, "unknown endpoint")
        except SecurityError as exc:
            self._fail(exc.status, str(exc))
        except Exception as exc:  # noqa: BLE001
            AUDIT.record("internal-error", f"POST {path}: {type(exc).__name__}: "
                                          f"{exc}"[:280], _client_ip(self))
            self._fail(500, "internal error")

    def _handle_execute(self, body: dict[str, Any], ip: str) -> None:
        global _pending_confirm_token
        action_id = body.get("action_id")
        if not isinstance(action_id, str):
            raise SecurityError("action_id required")
        raw_args = body.get("args") or {}
        if not isinstance(raw_args, dict) or len(raw_args) > 8:
            raise SecurityError("bad args")
        args: dict[str, str] = {}
        for k, v in raw_args.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise SecurityError("bad args")
            args[validate_identifier(k, max_chars=32)] = sanitize_text(v, max_chars=96)

        act = REGISTRY.get(action_id)  # validates module enabled

        if act.risk == "blocked":
            AUDIT.record("blocked-action", action_id, ip)
            raise SecurityError("action is blocked by policy", 403)

        if act.risk == "confirm":
            token = body.get("confirm_token")
            if not isinstance(token, str) or not token:
                # First step: mint a short-lived confirmation bound to this action.
                import secrets
                _pending_confirm_token = secrets.token_urlsafe(24)
                from .registry import REGISTRY as _Reg
                _Reg.put_confirm(
                    _pending_confirm_token,
                    PendingConfirm(
                        action_id=action_id,
                        token=_pending_confirm_token,
                        expires_at=time.time() + _CONFIRM_TTL_S,
                        payload={"args": args},
                    ),
                )
                AUDIT.record("confirm-needed", action_id, ip)
                self._send(
                    *_json(
                        {
                            "needs_confirm": True,
                            "confirm_token": _pending_confirm_token,
                            "label": act.label,
                            "description": act.description,
                            "network": act.network,
                            "mutating": act.mutating,
                        }
                    )
                )
                return
            # F-10: validate FIRST (definitive 403 for dead confirmations),
            # then gate on the anti-hammer cooldown BEFORE consuming the
            # single-use confirm — a cooling action must not silently burn
            # the user's confirmation (they would re-challenge for nothing).
            if not REGISTRY.peek_confirm(token, action_id, args):
                AUDIT.record("confirm-invalid", action_id, ip)
                raise SecurityError("invalid, expired, or mismatched confirmation", 403)
            if RUNNER.is_cooling(action_id):
                AUDIT.record("confirm-cooldown", action_id, ip)
                raise SecurityError("action cooling down — retry shortly", 429)
            pending = REGISTRY.take_confirm(token, action_id, args)
            if pending is None:
                # consumed between peek and take (concurrent spend) — correct
                AUDIT.record("confirm-invalid", action_id, ip)
                raise SecurityError("invalid, expired, or mismatched confirmation", 403)

        task = RUNNER.submit(action_id, args, source="ui")
        AUDIT.record("execute", f"{action_id} → {task.id}", ip)
        self._send(*_json({"task": task.public(include_output=False)}))

    def _handle_command(self, body: dict[str, Any], ip: str) -> None:
        raw = body.get("command")
        if not isinstance(raw, str):
            raise SecurityError("command required")
        result = parse_and_run(raw, COMMAND_CTX)
        AUDIT.record(
            "command" if result.ok else "command-reject",
            raw[:120],
            ip,
        )
        self._send(
            *_json(
                {
                    "ok": result.ok,
                    "kind": result.kind,
                    "lines": result.lines,
                    "data": result.data,
                }
            )
        )

    def _handle_cancel(self, body: dict[str, Any], ip: str) -> None:
        tid = body.get("task_id")
        if not isinstance(tid, str):
            raise SecurityError("task_id required")
        try:
            ok = RUNNER.cancel(tid)
        except SecurityError as exc:
            if exc.status == 404:
                ok = False  # unknown task: benign, report not-cancelled
            else:
                raise
        AUDIT.record("cancel", f"{tid} ok={ok}", ip)
        self._send(*_json({"cancelled": ok}))


class ScryvaneServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a usable accept backlog.

    The stdlib default (request_queue_size = 5) refuses connections whenever a
    handful arrive at once — a browser opening the page plus its assets, or any
    burst, produced spurious connection resets (found by the stress stage).
    """

    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True


def make_server(host: str = "0.0.0.0", port: int = 8787) -> ScryvaneServer:
    SAMPLER.start()
    # Register modules once (idempotent — tests may construct twice).
    from ..modules import astracradle as _ac
    from ..modules import system as _sys_mod
    from ..modules import traceglass as _tg

    known = {m["id"] for m in REGISTRY.list_modules()}
    if "astracradle" not in known:
        _ac.register()
    if "traceglass" not in known:
        _tg.register()
    if "system" not in known:
        _sys_mod.register(version=__version__)

    # Automatic update engine: pull Scryvane + module checkouts, reload itself.
    # A module checkout that changed gets *reconnected* (re-registered) in
    # place — no restart needed, because modules run as subprocesses and are
    # discovered from disk on every call.
    from .updater import start_updater

    start_updater(on_modules_updated=refresh_modules)
    for spec in default_specs():
        if spec.id not in FEEDS._specs:  # noqa: SLF001 — idempotent bootstrap
            FEEDS.register(spec)
    FEEDS.start()
    return ScryvaneServer((host, port), ScryvaneHandler)


def main() -> None:
    host = os.environ.get("SCRYVANE_HOST", "0.0.0.0")
    port = int(os.environ.get("SCRYVANE_PORT", "8787"))
    httpd = make_server(host, port)
    print(f"Scryvane v{__version__} listening on http://{host}:{port}")
    print("Open the URL above. The session token is embedded automatically.")

    # A supervisor (systemd) or an updater restart sends SIGTERM. Treat it like
    # Ctrl-C so in-flight task children are killed instead of orphaned.
    def _graceful(signum, _frame):
        raise KeyboardInterrupt

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _graceful)
        except (ValueError, OSError):     # not the main thread — ignore
            pass

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down…")
    finally:
        try:
            killed = RUNNER.shutdown()
            if killed:
                print(f"killed {killed} in-flight task process group(s)")
        except Exception:                 # pragma: no cover — shutdown path
            pass
        FEEDS.stop()
        SAMPLER.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
