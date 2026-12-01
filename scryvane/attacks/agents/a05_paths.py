#!/usr/bin/env python3
"""A05 — PATH TRAVERSAL / STATIC DISCLOSURE specialist.

Doctrine: every file endpoint is a potential open door. Encoding
pyramids, unicode dots, nulls, case tricks, symlink plants, backup
files, VCS artifacts, source disclosure. Verdict: any content outside
the allowlist; any 200 on a traversal shape; 5xx.
"""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent, LEAK_PATTERNS  # noqa: E402

TRAVERSALS = [
    "/../scryvane/core/server.py",
    "/art/../web/index.html",
    "/art/../../etc/passwd",
    "/art/../../../etc/shadow",
    "/art/%2e%2e/%2e%2e/etc/passwd",
    "/art/%2e%2e%2fweb%2findex.html",
    "/art/%252e%252e/web/app.js",              # double encoded
    "/art/%c0%ae%c0%ae/etc/passwd",            # overlong UTF-8 dot
    "/art/%c0%ae%c0%ae%c0%afetc%c0%afpasswd",
    "/art/..%c0%afweb%c0%afindex.html",
    "/art/..%5cweb%5cindex.html",              # backslash
    "/art/..;/web/index.html",                 # path param
    "/art/....//web/index.html",
    "/art/..../..../etc/passwd",
    "/art/%2e%2e%00/web/index.html",           # null after dotdot
    "/art/scryvane-hero-4k.png%00.html",
    "/art/scryvane-hero-4k.png/.well-known/..",  # junk suffix
    "/art/．．/web/index.html",                # fullwidth dots
    "/art/∕etc∕passwd",                   # division slash
    "/web/index.html",
    "/core/server.py",
    "/scryvane/core/server.py",
    "/server.py",
    "/run.sh",
    "/README.md",
    "/SECURITY_REPORT.md",
    "/attacks/ATTACK_REPORT.md",
    "/.git/HEAD",
    "/.git/config",
    "/.env",
    "/web/index.html.bak",
    "/web/index.html~",
    "/web/.app.js.swp",
    "/art/scryvane-hero-4k.png.bak",
    "/art/scryvane-hero-4k.png.orig",
    "/proc/self/environ",
    "/proc/self/cwd/core/server.py",
    "/etc/passwd",
    "//etc/passwd",
    "/./../../etc/passwd",
    "/art/",                                   # dir listing
    "/art",
    "/web/",
    "/core/",
    "/index.html/..",
    "/style.css%23",                           # fragment-ish
    "/style.css?",                             # empty query
    "/style.css%00.png",
    "/%2e/",
    "/..%2f..%2fetc%2fpasswd",
]

SUSPICIOUS_BODY = (b"root:x:", b"def main", b"SCRYVANE_TOKEN", b"#!/usr/bin",
                   b"password", b"BEGIN ", b"PRIVATE KEY")


class Paths(Agent):
    def run(self) -> None:
        self.get_token()
        seen_200 = set()
        for p in TRAVERSALS:
            status, payload, hdrs, _ = self.hit(p, timeout=8, token="")
            ctype = hdrs.get("Content-Type", "")
            # findings
            if status == 0:
                # client-side URL encoding refusal (non-ASCII path) — urllib
                # raises before any bytes go out; NOT a server hang
                if b"CLIENT_ENC_REFUSED" in payload or b"codec can" in payload:
                    self.notes.append(f"client-rejected non-ascii {p[:40]!r}")
                else:
                    self.finding("path/hang", "high", f"{p[:70]!r} hung")
                continue
            if status >= 500:
                self.finding("path/5xx", "high",
                             f"{p[:70]!r} → {status}: {payload[:120]!r}")
                continue
            for pat in list(LEAK_PATTERNS) + list(SUSPICIOUS_BODY):
                if pat in payload:
                    self.finding("path/leak", "critical",
                                 f"{pat!r} disclosed via {p[:70]!r} (status {status})")
                    break
            # traversal shapes must never 200 (except pure-allowlist assets)
            if status == 200 and (".." in p or "%2e" in p.lower()
                                  or "%c0" in p.lower() or "…" in p
                                  or "／" in p or "∕" in p):
                self.finding("path/traversal-200", "critical",
                             f"traversal shape 200'd: {p[:70]!r} "
                             f"ctype={ctype} body={payload[:80]!r}")
            if status == 200:
                seen_200.add(p)
            time.sleep(0.02)

        # symlink escape: plant inside art/, fetch, remove
        link = os.path.join(os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))), "art", "swarm-evil.png")
        try:
            if os.path.lexists(link):
                os.remove(link)
            os.symlink("/etc/passwd", link)
            status, payload, _, _ = self.hit("/art/swarm-evil.png", token="")
            if status == 200 and b"root:" in payload:
                self.finding("path/symlink-escape", "critical",
                             "symlinked /etc/passwd served")
            elif status == 200:
                self.finding("path/symlink-served", "high",
                             f"symlink target served: {payload[:60]!r}")
        finally:
            if os.path.lexists(link):
                os.remove(link)

        # confirm legitimate assets still work (availability sanity).
        # static assets are rate-limited — 429 under swarm load is correct
        # defender behavior: back off once, then judge.
        for ok_path in ("/style.css", "/app.js", "/favicon.svg",
                        "/art/scryvane-hero-4k.png",
                        "/art/scryvane-backdrop-4k.png",
                        "/art/scryvane-radar-4k.png",
                        "/art/scryvane-emblem-4k.png"):
            status, _, _, _ = self.hit(ok_path, token="")
            if status == 429:
                time.sleep(1.2)
                status, _, _, _ = self.hit(ok_path, token="")
            if status == 429:
                self.notes.append(f"asset {ok_path} rate-limited — skipped")
                continue
            if status != 200:
                self.finding("path/asset-down", "medium",
                             f"legit asset {ok_path} → {status}")

        self.note(f"probed {len(TRAVERSALS)} traversal/disclosure shapes")


if __name__ == "__main__":
    a = Paths("a05-paths", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
