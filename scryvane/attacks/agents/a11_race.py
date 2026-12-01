#!/usr/bin/env python3
"""A11 — RACE / CONCURRENCY specialist.

Doctrine: timing is a weapon. Concurrent confirm spends, concurrent
token mints at the cap, execute-vs-cancel interleavings, simultaneous
read/write on the same resources, first-load stampedes. Verdict: any
invariant broken (double-spend, lost update, 5xx, crash, wrong counts).
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402


class Race(Agent):
    def _parallel(self, n, fn, timeout=30):
        results = []
        lock = threading.Lock()

        def wrap(i):
            r = fn(i)
            with lock:
                results.append(r)

        threads = [threading.Thread(target=wrap, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=timeout)
        return results

    def run(self) -> None:
        self.get_token()
        if not self.module_available():
            self.note("AstraCradle absent — action probes skipped "
                      "(standalone is a supported mode)")
            return

        # 1) concurrent page loads → distinct valid tokens, or clean 429s
        #    (ISSUE_LIMIT rate-limits page loads — 429 is a defender WIN)
        def load(i):
            status, body, _, _ = self.hit("/", token="", use_token=False)
            m = re.search(rb'name="scryvane-token" content="([^"]+)"', body)
            return status, (m.group(1).decode() if m else "")
        results = self._parallel(20, load)
        statuses = [s for s, _ in results]
        tokens = [t for _, t in results if t]
        bad = [s for s in statuses if s not in (200, 429)]
        if bad:
            self.finding("race/page-load-fail", "medium",
                         f"page loads with unexpected status: {bad}")
        elif not tokens:
            self.notes.append("all page loads rate-limited (429) — skipped "
                              "uniqueness check")
        if len(set(tokens)) != len(tokens):
            self.finding("race/token-collision", "high",
                         f"only {len(set(tokens))} unique of {len(tokens)}")

        # 2) concurrent mint of the same confirm → all get DIFFERENT tokens
        #    (or clean errors), no 5xx
        def mint(i):
            status, payload, _, _ = self.hit(
                "/api/execute", method="POST",
                body={"action_id": "astracradle.self-check"})
            return status, payload
        minted = self._parallel(10, mint)
        codes = [c for c, _ in minted]
        if any(c >= 500 for c in codes):
            self.finding("race/mint-5xx", "high", f"mint codes={codes}")
        conf_tokens = []
        for c, p in minted:
            if c == 200:
                try:
                    d = json.loads(p)
                    if d.get("needs_confirm"):
                        conf_tokens.append(d["confirm_token"])
                except Exception:
                    self.finding("race/mint-bad-json", "medium", p[:80].decode(
                        "utf-8", "replace"))
        if conf_tokens and len(set(conf_tokens)) != len(conf_tokens):
            self.finding("race/mint-reuse", "high",
                         f"{len(conf_tokens)} mints reused tokens")

        # 3) concurrent spend of ONE confirm — exactly one winner
        if conf_tokens:
            # use the NEWEST mint: the registry bounds pending confirms
            # (cap 32) and concurrent agents can evict older ones
            ct = conf_tokens[-1]

            def spend(i, token=None):
                status, payload, _, _ = self.hit(
                    "/api/execute", method="POST",
                    body={"action_id": "astracradle.self-check",
                          "confirm_token": token or ct})
                return status
            # NOTE: this runs self-check once — cancel it immediately after.
            codes = self._parallel(15, lambda i: spend(i))
            wins = codes.count(200)
            if wins > 1:
                self.finding("race/double-spend", "critical",
                             f"{wins}/15 concurrent spends won on one token")
            elif wins == 0:
                # CONTROL: mint a fresh confirm and spend it cleanly. If the
                # control succeeds, the raced confirm was evicted under
                # multi-agent cap pressure (environment, not a defect);
                # if the control ALSO fails, the spend path is broken.
                cs, cp = mint(0)
                ct2 = ""
                if cs == 200:
                    try:
                        ct2 = json.loads(cp).get("confirm_token", "")
                    except Exception:
                        ct2 = ""
                if ct2:
                    ctrl = spend(0, token=ct2)
                    if ctrl == 429:
                        # cooldown under 11-agent load: the defender working,
                        # and F-10 means the confirm was preserved
                        self.note("control spend rate-limited (429) — "
                                  "defender win, confirm preserved")
                    elif ctrl == 200:
                        self.note("raced confirm was evicted under cap "
                                  "pressure; fresh control spend OK")
                    else:
                        self.finding("race/no-spend", "medium",
                                     f"control spend → {ctrl}; raced={codes}")
                else:
                    self.finding("race/no-spend", "medium",
                                 f"control mint failed ({cs}); raced={codes}")
            # cancel any spawned self-check task (retry a few times — the
            # task registers its kill-event slightly after submit returns)
            for _ in range(4):
                status, payload, _, _ = self.hit("/api/tasks")
                if status == 200:
                    for t in json.loads(payload)["tasks"]:
                        if t.get("action_id") == "astracradle.self-check" \
                                and t.get("status") == "running":
                            self.hit("/api/cancel", method="POST",
                                     body={"task_id": t["id"]})
                time.sleep(0.4)

        # 4) execute-vs-cancel interleaving on one task
        status, payload, _, _ = self.hit(
            "/api/execute", method="POST",
            body={"action_id": "astracradle.diagnose"})
        tid = ""
        if status == 200:
            try:
                tid = json.loads(payload)["task"]["id"]
            except Exception:
                pass
        if tid:
            def cancel_or_read(i):
                if i % 2 == 0:
                    return self.hit("/api/cancel", method="POST",
                                    body={"task_id": tid})[0]
                return self.hit(f"/api/tasks/{tid}")[0]
            codes = self._parallel(12, cancel_or_read)
            if any(c >= 500 for c in codes):
                self.finding("race/cancel-read-5xx", "high", f"codes={codes}")
            # invariant: task endpoint must always answer 200/404 with data
            status, payload, _, _ = self.hit(f"/api/tasks/{tid}")
            if status == 200:
                try:
                    t = json.loads(payload)["task"]
                    if t["status"] not in ("running", "done", "failed",
                                           "timeout", "killed", "rejected"):
                        self.finding("race/bad-state", "high",
                                     f"unknown task state {t['status']!r}")
                except Exception as e:
                    self.finding("race/task-corrupt", "high",
                                 f"task payload unparseable: {e}")
            # cancel the diagnose (long) so it doesn't hog the deck
            self.hit("/api/cancel", method="POST", body={"task_id": tid})

        # 5) mixed hammer: concurrent posts across endpoints — zero 5xx
        def hammer(i):
            ep, body = [
                ("/api/command", {"command": "status"}),
                ("/api/command", {"command": "tasks"}),
                ("/api/execute", {"action_id": "astracradle.version"}),
                ("/api/cancel", {"task_id": "deadbeef0000"}),
                ("/api/execute", {"action_id": "astracradle.uninstall"}),
            ][i % 5]
            return self.hit(ep, method="POST", body=body, timeout=10)[0]
        codes = self._parallel(25, hammer)
        bad = [c for c in codes if c >= 500 or c == 0]
        if bad:
            self.finding("race/hammer-5xx", "high",
                         f"mixed hammer produced {bad} (n={len(codes)})")
        # policy must hold under hammer: uninstall never 200
        # (covered: if any uninstall returned 200 it'd be a 200 in codes —
        #  can't attribute here; a07 covers policy)

        # 6) concurrent audit reads while POSTs write — no torn JSON
        def reader(i):
            s, p, _, _ = self.hit("/api/audit")
            if s == 200:
                try:
                    json.loads(p)
                except Exception:
                    return "torn"
            return "ok"
        # generate some audit writes concurrently
        def writer(i):
            self.hit("/api/command", method="POST",
                     body={"command": "version"})
            return "ok"
        res = self._parallel(10, lambda i: reader(i) if i % 2 else writer(i))
        if "torn" in res:
            self.finding("race/torn-audit", "high",
                         "audit endpoint returned unparseable JSON")


if __name__ == "__main__":
    a = Race("a11-race", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
