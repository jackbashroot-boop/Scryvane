"""Scryvane security layer — stdlib only.

Threat model (local single-user command center exposed through a preview
proxy during development):

  * POSTs require a per-session bearer token embedded in the served page
    (functions as auth + CSRF protection in opaque-origin iframes).
  * Host header must match an allowlist (DNS-rebinding defense).
  * Origin, when present, must match the request host (cross-site defense).
  * Token-issuing GETs and all POSTs are rate-limited per client IP.
  * All inputs are length-capped, control-char filtered, and pattern-checked.
  * Audit ring buffer records every sensitive event for the security report.

No cookies (opaque-origin safe), no CORS headers (never reflected), no
`unsafe-inline` in CSP (assets served as separate same-origin files).
"""

from __future__ import annotations

import re
import secrets
import threading
import time
from collections import deque
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_BODY_BYTES = 64 * 1024          # request body hard cap
MAX_COMMAND_CHARS = 512             # typed command cap
MAX_FIELD_CHARS = 256               # generic single-field cap
TOKEN_BYTES = 32                    # 256-bit session token

# Hostnames the server answers for. Loopback always; preview proxy hosts
# configurable via SCRYVANE_ALLOWED_HOSTS (comma separated, suffix match).
DEFAULT_HOST_SUFFIXES = (".e2b.app",)

# Session cap. Minting is separately rate-limited (ISSUE_LIMIT), so this is a
# second line of defense — but it must be generous enough that a preview tab,
# a test harness, and a swarm of concurrent agents don't evict each other's
# tokens mid-run (12 was too tight once the gauntlet ran 11 agents at once).
MAX_SESSIONS = 32

# Control characters we reject outright (tab/newline handled separately
# by callers that legitimately need them; JSON transport escapes them).
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# ANSI escape sequences (would corrupt terminal rendering if echoed).
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))?")


class SecurityError(Exception):
    """Raised with an HTTP-appropriate message for rejected requests."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# Unicode scrubbing (defect F-14)
# ---------------------------------------------------------------------------
# A lone surrogate (e.g. the JSON escape "\ud800") decodes fine in Python but
# cannot be encoded back to UTF-8. If such a string ever reaches a JSON
# response it raises UnicodeEncodeError — and if it reaches the audit log it
# poisons every later /api/audit call until restart.
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def scrub_unicode(value: str) -> str:
    """Replace unpaired surrogates with U+FFFD so the text can be encoded."""
    if not isinstance(value, str):
        return value
    return _SURROGATE_RE.sub("\ufffd", value)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def sanitize_text(value: str, max_chars: int = MAX_FIELD_CHARS, *, allow_newline: bool = False) -> str:
    """Strip control chars / ANSI, enforce length. Raises SecurityError."""
    if not isinstance(value, str):
        raise SecurityError("field must be a string")
    if len(value) > max_chars:
        raise SecurityError(f"field exceeds {max_chars} characters")
    value = _ANSI_RE.sub("", value)
    value = scrub_unicode(value)
    if allow_newline:
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    else:
        value = _CTRL_RE.sub("", value)
    return value.strip()


def validate_identifier(value: str, max_chars: int = 64) -> str:
    """Strict identifier: lowercase alnum + dash/underscore. Raises on anything else."""
    if not isinstance(value, str) or not value:
        raise SecurityError("missing identifier")
    if len(value) > max_chars:
        raise SecurityError("identifier too long")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", value):
        raise SecurityError("identifier has illegal characters")
    return value


def validate_argv_token(value: str) -> str:
    """Validate a single CLI flag token like '--diagnose' or '-V'."""
    if not isinstance(value, str) or not re.fullmatch(r"--?[A-Za-z0-9][A-Za-z0-9-]{0,63}", value):
        raise SecurityError("illegal CLI token")
    return value


def validate_keyword(value: str) -> str:
    """Free-form-but-safe keyword (help topics, pids, names)."""
    value = sanitize_text(value, max_chars=96)
    if not re.fullmatch(r"[A-Za-z0-9 ._/@#-]{1,96}", value):
        raise SecurityError("keyword contains illegal characters")
    # Path-shaped input has no business in a keyword slot (defense in depth).
    if ".." in value or value.startswith("/"):
        raise SecurityError("keyword contains illegal characters")
    return value


# ---------------------------------------------------------------------------
# Session tokens
# ---------------------------------------------------------------------------

class SessionManager:
    """Issues and verifies bearer tokens. Single active user on localhost."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens: dict[str, float] = {}   # token -> issued_at
        self._ttl = 12 * 3600                 # 12 h session

    def issue(self) -> str:
        token = secrets.token_urlsafe(TOKEN_BYTES)
        now = time.time()
        with self._lock:
            # Opportunistic expiry sweep.
            for t, ts in [kv for kv in self._tokens.items() if now - kv[1] > self._ttl]:
                self._tokens.pop(t, None)
            # Single-user app: bound concurrent sessions (anti token-flood),
            # but leave headroom for browser tabs + test harnesses + manual
            # probes sharing one machine. Minting itself is rate-limited
            # separately (ISSUE_LIMIT), so this is a second line of defense.
            if len(self._tokens) >= MAX_SESSIONS:
                oldest = min(self._tokens, key=self._tokens.__getitem__)
                self._tokens.pop(oldest, None)
            self._tokens[token] = now
        return token

    def verify(self, token: str | None) -> bool:
        if not token:
            return False
        with self._lock:
            issued = self._tokens.get(token)
            if issued is None:
                return False
            if time.time() - issued > self._ttl:
                self._tokens.pop(token, None)
                return False
        return True

    def revoke_all(self) -> None:
        with self._lock:
            self._tokens.clear()


# ---------------------------------------------------------------------------
# Rate limiting (per-IP token bucket)
# ---------------------------------------------------------------------------

class RateLimiter:
    def __init__(self, rate: float = 2.0, burst: int = 20) -> None:
        """rate = sustained requests/sec, burst = bucket capacity."""
        self.rate = rate
        self.burst = burst
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # ip -> (tokens, last_ts)

    def allow(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            tokens, last = self._buckets.get(ip, (float(self.burst), now))
            tokens = min(float(self.burst), tokens + (now - last) * self.rate)
            if tokens < 1.0:
                self._buckets[ip] = (tokens, now)
                return False
            self._buckets[ip] = (tokens - 1.0, now)
            # Bound memory: evict stale entries.
            if len(self._buckets) > 1024:
                cutoff = now - 3600
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] > cutoff}
            return True


# ---------------------------------------------------------------------------
# Host / Origin checks (DNS rebinding + cross-site defense)
# ---------------------------------------------------------------------------

class HostGuard:
    def __init__(self, extra_hosts: str | None = None) -> None:
        suffixes = list(DEFAULT_HOST_SUFFIXES)
        exact = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
        if extra_hosts:
            for h in extra_hosts.split(","):
                h = h.strip().lower()
                if h:
                    if h.startswith("."):
                        suffixes.append(h)
                    else:
                        exact.add(h)
        self.suffixes = tuple(suffixes)
        self.exact = exact

    def host_ok(self, host_header: str | None) -> bool:
        if not host_header:
            return False
        host = host_header.strip().lower()
        # Strip port (handle [ipv6]:port too).
        if host.startswith("["):
            end = host.find("]")
            hostname = host[1:end] if end != -1 else host
        else:
            hostname = host.rsplit(":", 1)[0]
        if hostname in self.exact:
            return True
        return any(hostname.endswith(s) for s in self.suffixes)

    def origin_ok(self, origin: str | None, host_header: str | None) -> bool:
        """Absent Origin is tolerated (same-origin navigations / non-browser
        clients with token). Present Origin must match the Host."""
        if origin is None or origin == "":
            return True
        if origin == "null":
            # Opaque-origin (sandboxed iframe preview). Token still required;
            # we accept it only alongside a valid session token.
            return True
        try:
            scheme, _, remainder = origin.partition("://")
            if not scheme or not remainder:
                return False
            # An Origin is exactly scheme://host[:port] — never a path or query.
            # Accepting "http://host/path" (F-13b) let a malformed Origin that
            # merely started with our host through.
            if "/" in remainder or "?" in remainder or "#" in remainder:
                return False
            origin_host = remainder.lower()
        except Exception:
            return False
        if not host_header:
            return False
        host = host_header.strip().lower()
        return origin_host == host


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------

class AuditLog:
    """In-memory ring buffer of security-relevant events (feeds /api/audit)."""

    def __init__(self, capacity: int = 500) -> None:
        self._lock = threading.Lock()
        self._events: deque[dict[str, Any]] = deque(maxlen=capacity)

    def record(self, kind: str, detail: str, ip: str = "-") -> None:
        entry = {"ts": time.time(), "kind": scrub_unicode(str(kind)),
                 "detail": scrub_unicode(str(detail))[:300],
                 "ip": scrub_unicode(str(ip))}
        with self._lock:
            self._events.append(entry)

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)[-limit:]


# ---------------------------------------------------------------------------
# Constant-time token compare helper (defense in depth)
# ---------------------------------------------------------------------------
