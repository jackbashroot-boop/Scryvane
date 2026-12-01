#!/usr/bin/env python3
"""A09 — SESSION / CRYPTO / PRIVACY auditor.

Doctrine: interrogate the token lifecycle and everything that could
leak it — entropy, rotation, fixation, cacheability, referer leakage,
timing side channels (statistical smoke test), TTL/config exposure.
"""

from __future__ import annotations

import re
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402


class Session(Agent):
    def run(self) -> None:
        # 1) mint several tokens — check uniqueness + entropy shape
        tokens = []
        for _ in range(6):
            status, body, hdrs, _ = self.hit("/", token="", use_token=False)
            m = re.search(rb'name="scryvane-token" content="([^"]+)"', body)
            if m:
                tokens.append(m.group(1).decode())
            if hdrs.get("Cache-Control") not in ("no-store",):
                self.finding("sess/cacheable-page", "high",
                             f"Cache-Control={hdrs.get('Cache-Control')!r} "
                             "on token-bearing page")
            time.sleep(0.3)
        if len(set(tokens)) != len(tokens):
            self.finding("sess/token-repeat", "high",
                         f"tokens not unique: {len(set(tokens))}/{len(tokens)}")
        for t in tokens:
            if len(t) < 40:
                self.finding("sess/token-short", "high",
                             f"token len {len(t)} (<40)")
                break
        # charset / distribution smoke test — only meaningful with >=5
        # tokens (fewer = rate-limited captures; 1 token can legitimately
        # show ~30 distinct chars by chance over a 64-char alphabet)
        if len(tokens) >= 5:
            chars = Counter("".join(tokens))
            if len(chars) < 40:
                self.finding("sess/token-low-variety", "medium",
                             f"only {len(chars)} distinct chars across "
                             f"{len(tokens)} tokens")
        elif tokens:
            self.notes.append(f"variety check skipped "
                              f"({len(tokens)} tokens captured)")

        # 2) rotation: old page token should still work until replaced…
        #    but a token from a page served BEFORE a server restart must die.
        #    (We cannot restart here — instead verify cap eviction is not
        #    silently disabling FRESH tokens: mint 14 pages, last must work.)
        fresh = ""
        for _ in range(14):
            status, body, _, _ = self.hit("/", token="", use_token=False)
            m = re.search(rb'name="scryvane-token" content="([^"]+)"', body)
            if m:
                fresh = m.group(1).decode()
        if fresh:
            status, _, _, _ = self.hit("/api/status", token=fresh)
            if status != 200:
                self.finding("sess/fresh-token-dead", "high",
                             f"newest token after 14 page loads → {status}")
        # oldest token after 14 loads may be evicted (cap) — 401 expected, not 5xx
        if tokens:
            status, _, _, _ = self.hit("/api/status", token=tokens[0])
            if status >= 500:
                self.finding("sess/evict-5xx", "medium",
                             f"evicted-token check → {status}")

        # 3) every non-index asset must carry NO token material
        for asset in ("/style.css", "/app.js", "/favicon.svg",
                      "/art/scryvane-hero-4k.png",
                      "/art/scryvane-backdrop-4k.png",
                      "/art/scryvane-radar-4k.png",
                      "/art/scryvane-emblem-4k.png"):
            status, payload, hdrs, _ = self.hit(asset, token="")
            if status == 429:
                # static-asset bucket is per-IP: under 11-agent load a 429 is
                # the rate limiter working. Back off once, then judge.
                time.sleep(1.2)
                status, payload, hdrs, _ = self.hit(asset, token="")
            if status == 429:
                self.note(f"{asset} rate-limited under swarm load — skipped")
                continue
            if status != 200:
                self.finding("sess/asset-missing", "medium",
                             f"{asset} → {status}")
                continue
            if re.search(rb'[A-Za-z0-9_-]{40,50}', payload) and \
                    asset.endswith((".css", ".js", ".svg")):
                # long token-like runs in code assets — verify not OUR tokens
                for t in tokens + ([fresh] if fresh else []):
                    if t and t.encode() in payload:
                        self.finding("sess/token-in-asset", "critical",
                                     f"live token embedded in {asset}")
            cc = hdrs.get("Cache-Control", "")
            if asset.endswith(".png") and cc not in ("no-store",):
                # static art caching is fine — note only
                pass

        # 4) page must not be shared-cache cacheable + must not set cookies
        status, body, hdrs, _ = self.hit("/", token="", use_token=False)
        if "set-cookie" in {k.lower() for k in hdrs}:
            self.finding("sess/cookie-set", "medium",
                         "server set a cookie (unexpected channel)")
        if "expires" in {k.lower() for k in hdrs}:
            self.finding("sess/page-expires", "medium",
                         "token page has Expires header")
        # pragma / referrer policy
        if hdrs.get("Referrer-Policy") in (None, ""):
            self.finding("sess/no-referrer-policy", "low",
                         "missing Referrer-Policy (token page)")

        # 5) timing smoke: valid vs invalid token latency (no oracle expected)
        real = fresh or (tokens[-1] if tokens else "")
        if real:
            def time_req(tok, n=12):
                dts = []
                for _ in range(n):
                    t0 = time.perf_counter()
                    self.hit("/api/status", token=tok, timeout=8)
                    dts.append(time.perf_counter() - t0)
                dts.sort()
                return dts[len(dts) // 2]   # median
            med_valid = time_req(real)
            med_invalid = time_req("z" * 43)
            # a 10x constant-time violation would be suspicious; noise-tolerant
            if med_invalid > 0 and med_valid > 0:
                ratio = max(med_valid, med_invalid) / min(med_valid, med_invalid)
                self.note(f"timing medians valid={med_valid*1000:.1f}ms "
                          f"invalid={med_invalid*1000:.1f}ms ratio={ratio:.1f}")
                if ratio > 8 and med_valid > 0.05:
                    self.finding("sess/timing-oracle", "medium",
                                 f"valid/invalid latency ratio {ratio:.1f}")

        # 6) security headers inventory on API responses
        status, _, hdrs, _ = self.hit("/api/status", token=self.token or real)
        required = {
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": None,
            "Content-Security-Policy": None,
        }
        for k, v in required.items():
            got = hdrs.get(k)
            if got is None:
                self.finding("sess/missing-header", "medium", f"missing {k}")
            elif v and got != v:
                self.finding("sess/wrong-header", "medium",
                             f"{k}={got!r} expected {v!r}")


if __name__ == "__main__":
    a = Session("a09-session", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
