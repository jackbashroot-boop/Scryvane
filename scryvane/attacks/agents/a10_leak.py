#!/usr/bin/env python3
"""A10 — INFO-LEAK / DEBUG-ENDPOINT / SOURCE-DISCLOSURE hunter.

Doctrine: assume the developer left a door open. Probe debug/admin/
metrics endpoints, common backup/VCS/env files, force errors to inspect
their bodies, enumerate response headers, and check error hygiene.
"""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent, LEAK_PATTERNS  # noqa: E402

DEBUG_PATHS = [
    "/debug", "/debug/", "/console", "/metrics", "/health", "/status",
    "/api", "/api/", "/api/debug", "/api/health", "/api/config",
    "/api/env", "/api/admin", "/api/token", "/api/sessions",
    "/api/internal", "/api/v1/status", "/swagger", "/openapi.json",
    "/docs", "/redoc", "/trace", "/server-status", "/.well-known/security.txt",
    "/robots.txt", "/sitemap.xml", "/favicon.ico", "/manifest.webmanifest",
    "/config.json", "/package.json", "/pyproject.toml", "/requirements.txt",
    "/Dockerfile", "/docker-compose.yml", "/.dockerignore",
    "/.git/HEAD", "/.git/index", "/.svn/entries", "/.hg/hgrc",
    "/.DS_Store", "/Thumbs.db", "/core", "/core/", "/modules",
    "/modules/", "/tests/", "/attacks/", "/logs/", "/log", "/tmp",
    "/server.py.bak", "/app.js.map", "/style.css.map",
    "/web/app.js.map", "/web/style.css.map",
    "/index.html.bak", "/index.html.old", "/index.html.save",
    "/backup", "/backup.zip", "/scryvane.zip", "/scryvane.tar.gz",
    "/.ssh/id_rsa", "/.bash_history", "/.netrc",
    "/api/tasks?format=debug", "/api/status?debug=1",
    "/api/status?pretty=true", "/api/status?format=xml",
]

ERROR_PROBES = [
    # things designed to make the server error if hygiene is poor
    ("/api/command", "POST", {"command": ["not", "a", "string"]}),
    ("/api/command", "POST", {"command": {"$ne": None}}),
    ("/api/execute", "POST", {"action_id": {"a": 1}}),
    ("/api/execute", "POST", {"action_id": "astracradle.diagnose",
                              "args": "notadict"}),
    ("/api/cancel", "POST", {"task_id": ["a"]}),
    ("/api/cancel", "POST", {}),
    ("/api/execute", "POST", {}),
    ("/api/command", "POST", {}),
]


class Leak(Agent):
    def run(self) -> None:
        self.get_token()

        # 1) debug/backup/VCS paths — must 404/400/403, never 200-with-data
        for p in DEBUG_PATHS:
            status, payload, hdrs, _ = self.hit(p, timeout=6, token="")
            if status == 0:
                self.finding("leak/hang", "medium", f"{p} hung")
                continue
            if status >= 500:
                self.finding("leak/5xx", "high",
                             f"{p} → {status}: {payload[:120]!r}")
                continue
            if status == 200:
                # allowed: our own known assets + root
                if p in ("/", "/favicon.ico", "/manifest.webmanifest",
                         "/.well-known/security.txt", "/robots.txt",
                         "/sitemap.xml"):
                    # these should NOT exist for this app → 200 = finding
                    if p != "/":
                        self.finding("leak/unexpected-200", "medium",
                                     f"{p} exists: {payload[:80]!r}")
                    continue
                self.finding("leak/debug-200", "high",
                             f"{p} served 200: {payload[:140]!r}")
            for pat in LEAK_PATTERNS:
                if pat in payload:
                    self.finding("leak/pattern", "critical",
                                 f"{pat!r} in {p} (status {status})")
            time.sleep(0.01)

        # 2) forced errors — response bodies must be clean JSON, no traces
        for ep, method, body in ERROR_PROBES:
            status, payload, hdrs, _ = self.hit(ep, method=method, body=body)
            if status >= 500:
                self.finding("leak/forced-5xx", "high",
                             f"{ep} {body} → {status}: {payload[:140]!r}")
            elif payload:
                for bad in (b"Traceback", b"File \"", b"line ", b"SyntaxError",
                            b"TypeError", b"KeyError", b"ValueError",
                            os.path.dirname(os.path.dirname(os.path.dirname(
                                os.path.abspath(__file__)))).encode(),
                            b"scryvane/core"):
                    if bad in payload:
                        self.finding("leak/error-detail", "critical",
                                     f"{bad!r} in error body of {ep}: "
                                     f"{payload[:160]!r}")
                        break
                # must be JSON
                if not payload.lstrip().startswith(b"{"):
                    self.finding("leak/non-json-error", "medium",
                                 f"{ep} → non-JSON: {payload[:80]!r}")

        # 3) header enumeration — no framework fingerprints
        status, _, hdrs, _ = self.hit("/", token="", use_token=False)
        joined = "\n".join(f"{k}: {v}" for k, v in hdrs.items())
        for bad in ("Server", "X-Powered-By", "Via", "X-AspNet-Version",
                    "X-Run-Time", "X-Debug"):
            for k in hdrs:
                if k.lower() == bad.lower():
                    v = hdrs[k]
                    if bad == "Server" and ("Python" in v or "BaseHTTP" in v
                                            or "Werkzeug" in v or "uvicorn" in v):
                        self.finding("leak/server-fingerprint", "medium",
                                     f"Server: {v}")
                    elif bad != "Server":
                        self.finding(f"leak/header-{bad.lower()}", "low",
                                     f"{k}: {v}")

        # 4) CORS reflection check: Origin echoed?
        for origin in ("https://evil.example", "null", "http://localhost:1"):
            status, _, hdrs, _ = self.hit(
                "/api/status", token=self.token, headers={"Origin": origin})
            acao = None
            for k, v in hdrs.items():
                if k.lower() == "access-control-allow-origin":
                    acao = v
            if acao:
                self.finding("leak/acao", "critical",
                             f"ACAO reflected for Origin={origin}: {acao}")

        # 5) verbose404? (path echo with filesystem info)
        status, payload, _, _ = self.hit("/definitely-missing-xyz", token="")
        if status == 404 and payload and not payload.lstrip().startswith(b"{"):
            self.finding("leak/verbose-404", "medium",
                         f"non-JSON 404: {payload[:100]!r}")
        for bad in (b"/home/", b"www-data", b"uvicorn", b"python3"):
            if bad in payload:
                self.finding("leak/404-detail", "high",
                             f"{bad!r} in 404 body")

        # 6) audit log content inspection (with token): no secrets
        status, payload, _, _ = self.hit("/api/audit")
        if status == 200:
            try:
                events = json.loads(payload)["events"]
            except Exception:
                events = []
            blob = json.dumps(events)
            if self.token and self.token in blob:
                self.finding("leak/audit-token", "critical",
                             "session token recorded in audit log")
            for ev in events:
                d = str(ev.get("detail", ""))
                if "content-length" in d.lower() and len(d) > 50:
                    pass  # our own audit of large bodies — fine
        self.note(f"probed {len(DEBUG_PATHS)} disclosure paths")


if __name__ == "__main__":
    a = Leak("a10-leak", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
