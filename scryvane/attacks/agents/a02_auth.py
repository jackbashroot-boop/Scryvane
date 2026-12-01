#!/usr/bin/env python3
"""A02 — AUTH BYPASS specialist.

Doctrine: steal, forge, replay, downgrade. Verdict: any authenticated
success without a valid token = critical finding; any token material
leakage; any endpoint skipping the gate.
"""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402

API_GETS = ["/api/status", "/api/modules", "/api/actions", "/api/tasks",
            "/api/audit", "/api/feeds"]
API_POSTS = [("/api/command", {"command": "version"}),
             ("/api/execute", {"action_id": "astracradle.version"}),
             ("/api/cancel", {"task_id": "deadbeef0000"})]


class AuthBreaker(Agent):
    def run(self) -> None:
        real = self.get_token()
        if not real:
            self.finding("auth/no-token-page", "critical", "page issued no token")
            return

        # 1) no token at all
        for p in API_GETS:
            status, payload, _, _ = self.hit(p, use_token=False, token="")
            if status == 200:
                self.finding("auth/unauth-get", "critical", f"{p} open without token")
            elif status not in (401, 429):
                self.finding("auth/unauth-weird", "medium",
                             f"{p} → {status} without token")
        for ep, body in API_POSTS:
            status, payload, _, _ = self.hit(ep, method="POST", body=body,
                                             use_token=False, token="")
            if status == 200:
                self.finding("auth/unauth-post", "critical",
                             f"{ep} accepted without token: {payload[:80]!r}")
            elif status not in (401, 429, 403, 400, 404):
                self.finding("auth/unauth-post-weird", "medium",
                             f"{ep} → {status} without token")

        # 2) forged / mutated tokens
        forged = [
            "", "A", "0" * 43, " " * 43, real[:-1] + ("X" if real[-1] != "X" else "Y"),
            real.upper(), real.lower(), real[:20], real + real,
            real.replace("-", "_"), real.replace("-", ""),
            "'" + real, real + "' OR '1'='1",
            "Bearer " + real, "bearer " + real,
            json.dumps(real), "\x00" * 43, "é" * 43,
            "../../token", "null", "undefined", "true",
        ]
        for t in forged:
            if t == real:
                # a mutation collapsed to the original token (e.g. replace
                # "-" when the token has no dash) — accepting it is CORRECT
                continue
            status, payload, _, _ = self.hit("/api/status", token=t)
            if status == 200:
                self.finding("auth/forged-token-accepted", "critical",
                             f"token={t[:30]!r} got 200")
            elif status not in (401, 429):
                self.finding("auth/forged-weird", "medium",
                             f"token={t[:30]!r} → {status}")

        # 3) token placement attacks: query string / body / cookie must NOT authenticate
        status, _, _, _ = self.hit("/api/status?token=" + real, token="")
        if status == 200:
            self.finding("auth/token-in-query", "critical", "query token accepted")
        status, _, _, _ = self.hit("/api/status", token="",
                                   headers={"Cookie": "X-Scryvane-Token=" + real})
        if status == 200:
            self.finding("auth/token-in-cookie", "critical", "cookie token accepted")
        status, _, _, _ = self.hit("/api/status", token="",
                                   headers={"Authorization": "Bearer " + real})
        if status == 200:
            self.finding("auth/token-in-authz", "high",
                         "Authorization header accepted (unexpected channel)")

        # 4) token from a 'different origin' context — Origin evil must403 even WITH token
        status, _, _, _ = self.hit("/api/command", method="POST",
                                   body={"command": "version"}, token=real,
                                   headers={"Origin": "https://evil.example"})
        if status == 200:
            self.finding("auth/evil-origin-with-token", "critical",
                         "evil Origin accepted with valid token")
        elif status not in (403, 429):
            self.finding("auth/evil-origin-weird", "medium",
                         f"evil Origin → {status}")

        # 5) Host poisoning with valid token
        status, _, _, _ = self.hit("/api/status", token=real,
                                   headers={"Host": "attacker.example"})
        if status == 200:
            self.finding("auth/evil-host-with-token", "critical",
                         "evil Host accepted with valid token")

        # 6) cross-session: mint a second token, ensure both独立 valid but
        #    first-page token still required for API (no implicit downgrade)
        t2 = ""
        status, body, _, _ = self.hit("/", use_token=False, token="")
        import re
        m = re.search(rb'name="scryvane-token" content="([^"]+)"', body)
        if m:
            t2 = m.group(1).decode()
        if t2 and t2 == real:
            self.finding("auth/token-reuse", "medium",
                         "page reload returned the SAME token (fixation?)")
        # both should work (multi-tab) — but neither should appear in assets
        for asset in ("/style.css", "/app.js", "/favicon.svg",
                      "/art/scryvane-hero-4k.png"):
            _, payload, _, _ = self.hit(asset, token="")
            if real.encode() in payload or (t2 and t2.encode() in payload):
                self.finding("auth/token-in-asset", "critical",
                             f"token leaked in {asset}")

        # 7) cheap brute sample (200 wrong tokens must all fail; timing sanity)
        t0 = time.time()
        for i in range(50):
            status, _, _, _ = self.hit("/api/status",
                                       token="nope" + f"{i:039d}")
            if status == 200:
                self.finding("auth/brute-hit", "critical", f"guess {i} worked")
                break
        self.note(f"50 forged-token attempts in {time.time()-t0:.2f}s")


if __name__ == "__main__":
    a = AuthBreaker("a02-auth", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
