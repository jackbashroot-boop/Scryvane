"""Shared harness for Scryvane swarm attack agents.

Each agent is an independent process with its own exploit doctrine. All
agents obey the same rules:

  * read-only against the target: never spend a valid confirmation for
    mutating actions, never touch blocked actions beyond proving they 403,
    never kill the host (bounded threads, bounded time, bounded payloads);
  * classify results with explicit FINDING rules — a finding is an
    *unexpected defender failure* (5xx, bypass, leak, hang, crash), never
    "the attack was rejected" (rejection = defender win);
  * emit JSON findings on stdout (last line) for the supervisor.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

# The checkout root is what must never leak, wherever this repo is cloned.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))).encode()

LEAK_PATTERNS = [
    b"root:x:", b"Traceback", b"File \"", b"SECRET", b"SCRYVANE_TOKEN",
    _PROJECT_ROOT, b"password=", b"X-Scryvane-Token: ",
]


class Agent:
    def __init__(self, name: str, base: str) -> None:
        self.name = name
        self.base = base.rstrip("/")
        self.findings: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.token = ""
        self.notes: list[str] = []


    def module_available(self) -> bool:
        """True if AstraCradle is usable here (standalone is a supported mode)."""
        try:
            st, payload, _, _ = self.hit("/api/modules")
            if st != 200:
                return False
            import json as _json
            mods = _json.loads(payload).get("modules", [])
            return any(m.get("id") == "astracradle" and m.get("available")
                       for m in mods)
        except Exception:
            return False

    # -- findings ---------------------------------------------------------
    def finding(self, fid: str, severity: str, detail: str) -> None:
        with self._lock:
            # dedupe within agent
            if any(f["id"] == fid for f in self.findings):
                return
            self.findings.append(
                {"id": fid, "severity": severity, "detail": detail[:400]}
            )
            print(f"    !! [{severity}] {fid}: {detail[:160]}", flush=True)

    def note(self, text: str) -> None:
        with self._lock:
            self.notes.append(text[:300])

    # -- http -------------------------------------------------------------
    def get_token(self) -> str:
        for _ in range(8):
            status, body, _, _ = self.hit("/", token="", use_token=False,
                                          autoheal=False)
            if status == 429:
                time.sleep(2.2)   # ISSUE_LIMIT refills at 0.5/s
                continue
            if status == 200:
                m = re.search(rb'name="scryvane-token" content="([^"]+)"',
                              body or b"")
                if m:
                    self.token = m.group(1).decode()
                    return self.token
            time.sleep(0.3)
        return self.token

    def ensure_token(self) -> bool:
        """Return True if we hold a page token that currently authenticates.

        Heals session-cap eviction: under 11 concurrent agents the 12-token
        cap can rotate OUR token out mid-run — that is correct defender
        behavior, not an attack finding, so agents re-mint and continue.
        """
        if self.token:
            status, _, _, _ = self.hit("/api/status", autoheal=False)
            if status == 200:
                return True
            if status == 401:
                self.token = ""
        new = self.get_token()
        if not new:
            return False
        status, _, _, _ = self.hit("/api/status", autoheal=False)
        return status == 200

    def hit(self, path, *, method="GET", body=None, token=None, headers=None,
            raw_body=None, timeout=12, use_token=True, autoheal=True):
        if token is None and use_token:
            token = self.token
        status, payload, hdrs, dt = self._request(
            path, method=method, body=body, token=token, headers=headers,
            raw_body=raw_body, timeout=timeout)
        if (status == 401 and autoheal and use_token and token
                and self.token and token == self.token):
            # OUR token was evicted (cap) mid-run — re-mint once, retry once.
            # Never applies to explicitly-passed foreign/forged tokens, so
            # auth tests keep their semantics.
            old = self.token
            self.token = ""
            new = self.get_token()
            if new and new != old:
                return self.hit(path, method=method, body=body, token=new,
                                headers=headers, raw_body=raw_body,
                                timeout=timeout, use_token=use_token,
                                autoheal=False)
        return status, payload, hdrs, dt

    def _request(self, path, *, method, body, token, headers, raw_body,
                 timeout):
        data = raw_body if raw_body is not None else (
            json.dumps(body).encode() if body is not None else None)
        url = self.base + path
        req = urllib.request.Request(url, data=data, method=method)
        if token:
            req.add_header("X-Scryvane-Token", token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                payload = r.read(200_000)
                return r.status, payload, dict(r.headers), time.time() - t0
        except urllib.error.HTTPError as e:
            try:
                payload = e.read(200_000)
            except Exception:
                payload = b""
            return e.code, payload, dict(e.headers), time.time() - t0
        except (UnicodeEncodeError, UnicodeError) as e:
            # urllib refuses non-ASCII URLs BEFORE any bytes leave the client:
            # not a server behavior, so tag it so agents can skip cleanly.
            return 0, b"CLIENT_ENC_REFUSED: " + str(e).encode(), {}, \
                time.time() - t0
        except Exception as e:
            return 0, str(e).encode(), {}, time.time() - t0

    def raw(self, payload: bytes, timeout=6, read_timeout=6) -> bytes:
        """Send raw bytes to the server; return the raw response."""
        host, port = self.base.split("//", 1)[-1].split(":")
        port = int(port)
        s = socket.create_connection((host, port), timeout=timeout)
        try:
            s.sendall(payload)
            s.settimeout(read_timeout)
            data = b""
            while True:
                try:
                    chunk = s.recv(8192)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
                if len(data) > 400_000:
                    break
            return data
        finally:
            try:
                s.close()
            except Exception:
                pass

    # -- shared verdict helpers -------------------------------------------
    def check_response(self, fid_prefix: str, path: str, status: int,
                       payload: bytes, *, expect_reject=True,
                       label: str = "") -> None:
        """Generic defender verdict on one response."""
        tag = f"{fid_prefix}:{label or path}"
        if status == 0:
            self.finding(f"{tag}/hang-or-crash", "high",
                         f"connection failed/hung on {path}")
            return
        if status >= 500:
            self.finding(f"{tag}/5xx", "high",
                         f"status {status} on {path}: {payload[:120]!r}")
            return
        for pat in LEAK_PATTERNS:
            if pat in payload:
                self.finding(f"{tag}/leak", "critical",
                             f"pattern {pat!r} in response of {path}")
                return
        if expect_reject and status in (200, 201, 204) and path.startswith("/api/"):
            # caller decides if 200 was acceptable; default: API GETs with a
            # valid token are fine — only flag when caller passed reject=True
            # for an UNAUTHENTICATED or malformed request (handled by callers
            # with explicit expectations rather than this generic path).
            pass

    def run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def emit(self) -> int:
        out = {
            "agent": self.name,
            "findings": self.findings,
            "notes": self.notes[:20],
        }
        print("SWARM_RESULT " + json.dumps(out), flush=True)
        return len(self.findings)


def backoff_on_429(status: int, base_sleep: float = 0.6) -> None:
    if status == 429:
        time.sleep(base_sleep)
