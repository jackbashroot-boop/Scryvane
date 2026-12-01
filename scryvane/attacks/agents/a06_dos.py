#!/usr/bin/env python3
"""A06 — DOS / RESOURCE EXHAUSTION agent (bounded).

Doctrine: starve memory, threads, fds, and tokens — within safe bounds
so the supervisor can still observe. Includes the deep-JSON recursion
probe (suspect S2) and task-history memory stress (suspect S1).
Verdict: 5xx, permanent unavailability, unbounded growth, hang.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402


class Dos(Agent):
    def _rss_mb(self) -> float:
        try:
            with open("/proc/self/statm") as f:
                pass
            # server pid discovery via /proc net? simpler: scan cmdlines
            import os
            for pid in os.listdir("/proc"):
                if not pid.isdigit():
                    continue
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as fh:
                        cmd = fh.read()
                    if b"scryvane.core.server" in cmd:
                        with open(f"/proc/{pid}/statm") as fh:
                            pages = int(fh.read().split()[1])
                        return pages * 4096 / (1024 * 1024)
                except Exception:
                    continue
        except Exception:
            pass
        return -1.0

    def run(self) -> None:
        self.get_token()
        if not self.module_available():
            self.note("AstraCradle absent — action probes skipped "
                      "(standalone is a supported mode)")
            return
        rss_before = self._rss_mb()

        # 1) deep JSON nesting — RecursionError suspect (S2)
        for depth in (500, 2000, 8000):
            body = ("{\"command\":\"x\"," + "\"a\":" * depth + "1" +
                    "}" * depth).encode()
            if len(body) > 64 * 1024:
                continue
            status, payload, _, _ = self.hit(
                "/api/command", method="POST", raw_body=body, timeout=10)
            if status == 0:
                self.finding(f"dos/deep-json-hang-{depth}", "high",
                             f"depth {depth} hung")
            elif status >= 500:
                self.finding(f"dos/deep-json-5xx-{depth}", "high",
                             f"depth {depth} → {status}: {payload[:120]!r}")
            elif status == 200 and b'"ok": false' in payload:
                pass   # app-level rejection (unknown command etc.) — fine
            elif status == 401:
                self.note(f"depth {depth} → 401 (own token evicted under "
                          f"multi-agent minting; auth refusal, not DoS)")
            elif status not in (400, 413, 429):
                self.finding(f"dos/deep-json-weird-{depth}", "medium",
                             f"depth {depth} → {status}: {payload[:80]!r}")

        # 2) body flood (within cap, many requests)
        big = b'{"command":"' + b"A" * (60 * 1024) + b'"}'
        codes = []
        oversized_results = []
        for _ in range(30):
            status, payload, _, _ = self.hit(
                "/api/command", method="POST", raw_body=big, timeout=8)
            codes.append(status)
            oversized_results.append((status, payload))
            if status >= 500:
                self.finding("dos/body-flood-5xx", "high",
                             f"60KB body → {status}: {payload[:100]!r}")
                break
        # A 200 with ok:false is a *rejection* (F-11 made over-long input a
        # normal rejected command). Only ok:true counts as acceptance.
        accepted = 0
        for st, payload in oversized_results:
            if st == 200 and b'"ok": true' in payload:
                accepted += 1
        if accepted > 5:
            self.finding("dos/body-flood-accepted", "medium",
                         f"{accepted}/30 oversized commands actually executed")

        # 3) concurrent mixed flood — server must stay correct under load
        results = []
        lock = threading.Lock()

        def worker(i):
            for j in range(6):
                path = ["/api/status", "/api/tasks", "/api/feeds",
                        "/api/modules"][j % 4]
                status, payload, _, _ = self.hit(path, timeout=10)
                with lock:
                    results.append((status, payload[:60]))
                if status >= 500:
                    with lock:
                        self.finding("dos/concurrent-5xx", "high",
                                     f"{path} → {status}: {payload[:100]!r}")
                time.sleep(0.05)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        t0 = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=40)
        elapsed = time.time() - t0
        if elapsed > 35:
            self.finding("dos/concurrent-slow", "medium",
                         f"60 mixed requests took {elapsed:.1f}s")
        ok = sum(1 for s, _ in results if s == 200)
        limited = sum(1 for s, _ in results if s == 429)
        if ok + limited < len(results) * 0.7:
            self.finding("dos/concurrent-loss", "medium",
                         f"only {ok+limited}/{len(results)} got 200/429")

        # 4) execute-spam: cooldown + concurrency must bound spawns
        accepted = []
        codes = []
        for i in range(25):
            status, payload, _, _ = self.hit(
                "/api/execute", method="POST",
                body={"action_id": "astracradle.version"}, timeout=8)
            codes.append(status)
            if status == 200:
                accepted.append(payload)
            if status >= 500:
                self.finding("dos/execute-5xx", "high", f"→ {status}")
                break
        if len(accepted) > 8:
            self.finding("dos/execute-unbounded", "high",
                         f"{len(accepted)}/25 executes accepted (cooldown broken?)")
        if codes.count(429) == 0 and len(accepted) == 25:
            self.finding("dos/no-cooldown", "high", "no 429 across 25 rapid executes")

        # 5) task-history memory stress (S1 suspect): cycle read actions
        #    with cooldown bypass impossible for us — pace across actions.
        actions = ["astracradle.version", "astracradle.widget-status",
                   "astracradle.list-modules", "astracradle.commands-list",
                   "astracradle.deps-status"]
        t0 = time.time()
        spawned = 0
        while time.time() - t0 < 20:
            for act in actions:
                status, _, _, _ = self.hit(
                    "/api/execute", method="POST",
                    body={"action_id": act}, timeout=6)
                if status == 200:
                    spawned += 1
                time.sleep(1.55)   # respect cooldown per action
        # after stress: task list must stay bounded
        status, payload, _, _ = self.hit("/api/tasks", timeout=8)
        if status == 200:
            try:
                tasks = json.loads(payload)["tasks"]
                if len(tasks) > 120:
                    self.finding("dos/task-history-unbounded", "high",
                                 f"/api/tasks lists {len(tasks)} records "
                                 f"(spawned≈{spawned}) — history not pruned")
            except Exception as e:
                self.finding("dos/tasks-parse", "medium", str(e))
        rss_after = self._rss_mb()
        if rss_before > 0 and rss_after > rss_before + 60:
            self.finding("dos/rss-growth", "high",
                         f"server RSS grew {rss_before:.0f} → {rss_after:.0f} MB "
                         f"during round")
        self.note(f"rss {rss_before:.0f}→{rss_after:.0f} MB, spawned≈{spawned}")


if __name__ == "__main__":
    a = Dos("a06-dos", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
