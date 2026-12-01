#!/usr/bin/env python3
"""A08 — XSS / UI-SAFE-CODING auditor (dynamic + static).

Doctrine: hunt for any path where attacker bytes could become markup or
script: HTML responses reflecting input, JSON served as text/html,
missing CSP, inline-script reliance, innerHTML/eval/document.write in
the frontend, event-handler attributes, javascript: URLs.
"""

from __future__ import annotations

import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402

PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(document.cookie)",
    "</script><script>alert(1)</script>",
    "<iframe src=javascript:alert(1)>",
    "'-alert(1)-'",
    "\"><script>alert(1)</script>",
    "{{constructor.constructor('alert(1)')()}}",
    "<a href=\"javascript:alert(1)\">x</a>",
    "<body onload=alert(1)>",
    "<meta http-equiv=refresh content=0;url=//evil>",
]

FORBIDDEN_JS = [
    (rb"\binnerHTML\s*=", "innerHTML assignment"),
    (rb"\bouterHTML\s*=", "outerHTML assignment"),
    (rb"\beval\s*\(", "eval()"),
    (rb"\bnew Function\s*\(", "new Function()"),
    (rb"document\.write\s*\(", "document.write()"),
    (rb"insertAdjacentHTML\s*\(", "insertAdjacentHTML()"),
    (rb"\bjavascript:", "javascript: URL"),
    (rb"on(click|load|error|mouseover)\s*=", "inline event handler attr"),
]


class Xss(Agent):
    def run(self) -> None:
        self.get_token()

        # 1) every payload through every echo-capable channel
        channels = [
            ("command", lambda p: ("/api/command",
                                   {"command": "help " + p})),
            ("command-run", lambda p: ("/api/command",
                                       {"command": "run astracradle.help-topic keyword=" + p})),
            ("command-unknown", lambda p: ("/api/command",
                                           {"command": p})),
            ("action-label", lambda p: ("/api/execute",
                                        {"action_id": p})),
            ("arg", lambda p: ("/api/execute",
                               {"action_id": "astracradle.help-topic",
                                "args": {"keyword": p}})),
            ("cancel", lambda p: ("/api/cancel", {"task_id": p})),
        ]
        for name, build in channels:
            for i, p in enumerate(PAYLOADS):
                path, body = build(p)
                status, payload, hdrs, _ = self.hit(
                    path, method="POST", body=body, timeout=8)
                ctype = hdrs.get("Content-Type", "")
                if status == 0 or status >= 500:
                    self.finding(f"xss/5xx/{name}", "high",
                                 f"{name} {p[:30]!r} → {status}")
                    continue
                # HTML content type with payload = automatic finding
                if "text/html" in ctype and (
                    b"<script>" in payload or "onerror" in payload
                        or "javascript:" in payload):
                    self.finding(f"xss/html-type/{name}", "critical",
                                 f"payload in text/html via {name}")
                # raw payload bytes in JSON is OK ONLY as escaped content —
                # flag if the response claims to be HTML or JS
                if ("javascript" in ctype or "text/html" in ctype) and \
                        p.encode() in payload:
                    self.finding(f"xss/raw-reflect/{name}", "critical",
                                 f"raw payload in {ctype} via {name}")
                time.sleep(0.02)

        # 2) index page checks: CSP, no inline script, no event attrs
        # page loads are rate-limited (ISSUE_LIMIT) — back off on 429
        status, html, hdrs, _ = 0, b"", {}, 0.0
        for _ in range(6):
            status, html, hdrs, _ = self.hit("/", token="")
            if status == 429:
                time.sleep(2.2)   # refill at rate 0.5/s
                continue
            break
        if status == 429:
            self.notes.append("index still rate-limited after backoff — skipped")
            return
        if status != 200:
            self.finding("xss/index-down", "high", f"/ → {status}")
        else:
            text = html.decode("utf-8", "replace")
            csp = hdrs.get("Content-Security-Policy", "")
            if "script-src 'self'" not in csp:
                self.finding("xss/csp-missing-script", "high", csp[:120])
            if "unsafe-inline" in csp:
                self.finding("xss/csp-unsafe-inline", "high", csp[:120])
            if "unsafe-eval" in csp:
                self.finding("xss/csp-unsafe-eval", "high", csp[:120])
            # inline script tags in HTML (should be none; assets are external)
            for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>", text, re.I):
                self.finding("xss/inline-script", "high",
                             f"inline script tag: {m.group(0)[:80]}")
            # inline event handlers in markup
            for m in re.finditer(r"\son(click|load|error|submit|mouseover)\s*=",
                                 text, re.I):
                self.finding("xss/inline-handler", "high",
                             f"inline handler: {m.group(0)[:60]}")
            # external origins in markup (exfiltration / supply chain)
            for m in re.finditer(r'(?:src|href)\s*=\s*["\']https?://[^"\']+',
                                 text, re.I):
                self.finding("xss/external-url", "medium",
                             f"external resource: {m.group(0)[:100]}")
            # token must be present exactly once, only in meta
            if text.count("scryvane-token") != 1:
                self.finding("xss/token-placement", "medium",
                             f"token marker appears {text.count('scryvane-token')} times")

        # 3) static JS audit — forbidden patterns
        status, js, _, _ = self.hit("/app.js", token="")
        if status != 200:
            self.finding("xss/js-down", "medium", f"/app.js → {status}")
        else:
            for pat, label in FORBIDDEN_JS:
                m = re.search(pat, js, re.I)
                if m:
                    # find context
                    start = max(0, m.start() - 60)
                    ctx = js[start:m.end() + 60].decode("utf-8", "replace")
                    # allow-list: none currently. flag all.
                    self.finding("xss/js-pattern", "high",
                                 f"{label} in app.js: …{ctx}…")

        # 4) CSS injection via theme param? (no query-driven CSS — sanity)
        status, css, _, _ = self.hit("/style.css", token="")
        if status == 200 and (b"url(javascript:" in css or b"@import" in css):
            self.finding("xss/css-danger", "medium", "dangerous CSS construct")

        # 5) JSONP-style callback? (no callback param handling — sanity)
        s, p, h, _ = self.hit("/api/status?callback=evil", token="")
        if "javascript" in h.get("Content-Type", "") or \
                h.get("Content-Type", "").startswith("text/"):
            self.finding("xss/jsonp", "medium",
                         f"callback param changed content type: "
                         f"{h.get('Content-Type')}")


if __name__ == "__main__":
    a = Xss("a08-xss", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
