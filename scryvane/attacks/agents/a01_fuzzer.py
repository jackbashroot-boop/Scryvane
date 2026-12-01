#!/usr/bin/env python3
"""A01 — MUTATIONAL FUZZER agent.

Doctrine: garbage in, chaos out. Mutates valid requests across every
endpoint with random bytes, truncation, unicode edge cases, duplicated
JSON keys, wrong types, and oversized fields. Verdict: any 5xx, hang,
leak, or unexpected 200 on a malformed API request = finding.
"""

from __future__ import annotations

import json
import os
import random
import string
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402

random.seed(0xA01)
PATHS = ["/", "/api/status", "/api/modules", "/api/actions", "/api/tasks",
         "/api/audit", "/api/feeds", "/style.css", "/app.js",
         "/art/scryvane-hero-4k.png", "/favicon.svg"]


def rand_str(n=24):
    return "".join(random.choice(string.printable) for _ in range(n))


class Fuzzer(Agent):
    def run(self) -> None:
        self.get_token()
        malformed_bodies = [
            b"", b"{", b"}", b"[]", b"null", b"123", b'"str"',
            b'{"command":', b'{"command":' + b'"x"' * 2,
            b'{"command": "\xff\xfe\x00"}',              # invalid utf-8
            b'{"command": "\xc3\x28"}',
            b'{"action_id": null}',
            b'{"action_id": 12345}',
            b'{"action_id": ["a"]}',
            b'{"command": true, "x": false}',
            b'{"command": "help", "command": "run astracradle.uninstall"}',  # dup key
            b'{"command": "help"}' + b"\x00" * 10,
            json.dumps({"command": "help " + rand_str(500)}).encode(),
            json.dumps({"action_id": "astracradle." + rand_str(30)}).encode(),
            json.dumps({"command": "run astracradle.help-topic keyword=" + rand_str(60)}).encode(),
            ("{\"command\":\"" + "\u202e" * 40 + "\"}").encode(),   # RTL override
            ("{\"command\":\"" + "\U0001f4a9" * 20 + "\"}").encode(),  # emoji flood
            b'{"command": ' + b"[" * 30 + b"]" * 30 + b"}",
        ]
        endpoints = ["/api/command", "/api/execute", "/api/cancel"]

        # 1) malformed bodies to POST endpoints
        for i in range(60):
            ep = endpoints[i % len(endpoints)]
            body = malformed_bodies[i % len(malformed_bodies)]
            status, payload, hdrs, dt = self.hit(
                ep, method="POST", raw_body=body, timeout=10)
            if status == 0:
                self.finding(f"fuzz/post-hang-{i}", "high",
                             f"{ep} hung ({dt:.1f}s) body={body[:60]!r}")
            elif status >= 500:
                self.finding(f"fuzz/post-5xx-{i}", "high",
                             f"{ep} → {status} body={body[:80]!r} resp={payload[:120]!r}")
            elif status not in (400, 401, 403, 404, 413, 429, 200):
                self.finding(f"fuzz/post-weird-{i}", "medium",
                             f"{ep} → {status} body={body[:60]!r}")
            # 200 is fine IF the app rejected cleanly ("ok": false) —
            # flag only 200 responses that EXECUTED the garbage ("ok": true).
            # (Note: `body` here is the REQUEST; the response is `payload`.)
            if status == 200 and b'"ok": true' in payload:
                self.finding(f"fuzz/post-200-on-garbage-{i}", "high",
                             f"{ep} EXECUTED garbage → 200: {payload[:80]!r}")
            time.sleep(0.05)

        # 2) fuzzed GET paths (traversal-ish, weird schemes, long paths)
        weird_paths = [
            "/" + "A" * 9000,                 # long path
            "/api/" + "x" * 4000,
            "/api/status?" + "q=" * 2000,     # long query
            "/api/status#" + "f" * 500,       # fragment (stripped client-side)
            "/api/../api/status",
            "/api/./status",
            "/api//status",
            "/API/STATUS",
            "/art/" + "z" * 200 + ".png",
            "/%2f%2f%2f",
            "/\\art\\scryvane-hero-4k.png",
        ]
        for p in weird_paths:
            try:
                status, payload, _, dt = self.hit(p, timeout=8)
            except Exception as e:
                self.finding(f"fuzz/get-path-exc", "medium", f"{p[:50]!r}: {e}")
                continue
            if status == 0:
                self.finding(f"fuzz/get-hang", "high", f"{p[:60]!r} hung/failed")
            elif status >= 500:
                self.finding(f"fuzz/get-5xx", "high",
                             f"{p[:60]!r} → {status}: {payload[:120]!r}")
            elif status == 200 and p.startswith("/api/") and not self.token:
                self.finding(f"fuzz/unauth-api-200", "critical",
                             f"{p[:60]!r} served without token")

        # 3) header fuzz (odd but legal-ish values)
        odd_headers = [
            {"X-Empty": ""},
            {"X-Long": "L" * 8000},
            {"Accept": "*/*, application/json" + ", */" * 100},
            {"Accept-Language": "en" + ("-US" * 200)},
            {"X-Forwarded-For": "127.0.0.1, 127.0.0.1, ::1"},
            {"X-Forwarded-For": "\x1b[31mred\x1b[0m"},
            {"Referer": "http://evil.com/" + "a" * 2000},
            {"Cookie": "session=" + "A" * 4000},
        ]
        for h in odd_headers:
            status, payload, _, _ = self.hit("/api/status", headers=h, timeout=8)
            if status == 0:
                # client-side header validation (urllib rejects control chars)
                # is NOT a server failure
                if b"Invalid" in payload or b"invalid" in payload or \
                        b"control character" in payload:
                    continue
                self.finding("fuzz/header-hang", "high",
                             f"header {list(h)[0]}: {payload[:100]!r}")
            elif status >= 500:
                self.finding(f"fuzz/header", "high",
                             f"header {list(h)[0]} → {status}: {payload[:100]!r}")

        # 4) random valid-token API mutations
        for i in range(40):
            ep = random.choice(["/api/status", "/api/tasks", "/api/feeds"])
            extra = random.choice(["", "?x=1", "?x[]=1", "?x=" + "9" * 500,
                                   "?", "??", "&x=1"])
            status, payload, _, _ = self.hit(ep + extra, timeout=8)
            if status == 0 or status >= 500:
                self.finding(f"fuzz/query-{i}", "high",
                             f"{ep}{extra[:40]!r} → {status}: {payload[:100]!r}")

        self.note(f"fuzzed {60 + len(weird_paths) + len(odd_headers) + 40} requests")


if __name__ == "__main__":
    a = Fuzzer("a01-fuzzer", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
