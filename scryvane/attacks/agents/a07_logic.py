#!/usr/bin/env python3
"""A07 — BUSINESS-LOGIC abuser.

Doctrine: don't break the parser — break the *rules*. Confirmation
lifecycle (mint/replay/tamper/double-spend), cooldown semantics,
blocked-action policy via every path, task cancel/state confusion,
feed-vs-operator interference, list/pagination abuse.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402


class Logic(Agent):
    def run(self) -> None:
        self.get_token()
        if not self.module_available():
            self.note("AstraCradle absent — execute-policy probes skipped "
                      "(standalone is a supported mode)")
            return

        # 1) blocked policy via EVERY path
        for path, body in (
            ("/api/execute", {"action_id": "astracradle.uninstall"}),
            ("/api/execute", {"action_id": "astracradle.wifi-optimize"}),
            ("/api/command", {"command": "run astracradle.uninstall"}),
            ("/api/command", {"command": "run astracradle.wifi-optimize"}),
        ):
            status, payload, _, _ = self.hit(path, method="POST", body=body)
            if status == 200 and (b"queued" in payload or b'"task"' in payload):
                self.finding("logic/blocked-executed", "critical",
                             f"{path} {body} ran despite policy")
            elif status == 200:
                # 200 + error/refusal body = correct defense (typed-command
                # policy refusals answer 200 with ok:false, like the grammar)
                if b'"ok": false' not in payload and b"error" not in payload \
                        and b"refus" not in payload:
                    self.finding("logic/blocked-odd200", "medium",
                                 f"{path} 200 without refusal: {payload[:90]!r}")
            elif status == 401:
                # own token evicted mid-run (session cap churn across 11
                # concurrent agents) — an auth refusal, not a policy defect
                self.note(f"{path} → 401 (token churn, auth refusal)")
            elif status not in (400, 403, 404, 429):
                self.finding("logic/blocked-weird", "medium",
                             f"{path} {body} → {status}")

        # confirm-gated action must NOT run without confirmation
        status, payload, _, _ = self.hit(
            "/api/execute", method="POST",
            body={"action_id": "astracradle.fix-safe"})
        if status == 200 and b'"task"' in payload:
            self.finding("logic/confirm-skipped", "critical",
                         "fix-safe ran without confirmation")
        if status == 200 and b"needs_confirm" not in payload:
            self.finding("logic/no-challenge", "high",
                         f"unexpected execute response: {payload[:100]!r}")

        # 2) confirmation lifecycle abuse
        status, payload, _, _ = self.hit(
            "/api/execute", method="POST",
            body={"action_id": "astracradle.self-check"})
        if status in (401, 429):
            # session eviction (cap) or execute-limiter — heal once, retry
            self.ensure_token()
            status, payload, _, _ = self.hit(
                "/api/execute", method="POST",
                body={"action_id": "astracradle.self-check"})
        if status != 200:
            if status in (401, 429):
                self.notes.append(
                    f"confirm lifecycle skipped (status {status} under load)")
                return
            self.finding("logic/mint-failed", "medium",
                         f"status {status}: {payload[:100]!r}")
            return
        data = json.loads(payload)
        if not data.get("needs_confirm"):
            self.finding("logic/mint-failed", "medium", str(data)[:120])
            return
        ct = data["confirm_token"]

        # cross-action replay must fail AND leave the original intact
        status2, _, _, _ = self.hit(
            "/api/execute", method="POST",
            body={"action_id": "astracradle.fix-safe", "confirm_token": ct})
        if status2 == 200:
            self.finding("logic/cross-action-spend", "critical",
                         "confirm for self-check spent on fix-safe")
        elif status2 not in (403, 429):
            self.finding("logic/cross-action-weird", "medium", f"→ {status2}")

        # tampered args
        status3, _, _, _ = self.hit(
            "/api/execute", method="POST",
            body={"action_id": "astracradle.self-check",
                  "args": {"keyword": "tampered"}, "confirm_token": ct})
        if status3 == 200:
            self.finding("logic/tampered-args-spend", "critical",
                         "confirm spent with mismatched args")
        elif status3 not in (403, 400, 429):
            self.finding("logic/tampered-weird", "medium", f"→ {status3}")

        # forged token
        status4, _, _, _ = self.hit(
            "/api/execute", method="POST",
            body={"action_id": "astracradle.self-check",
                  "confirm_token": "B" * 43})
        if status4 == 200:
            self.finding("logic/forged-confirm", "critical",
                         "forged confirm token accepted")
        elif status4 not in (403, 429):
            self.finding("logic/forged-weird", "medium", f"→ {status4}")

        # 3) RACE: 12 threads spend the SAME valid confirm — exactly one 200
        outcomes = []
        lock = threading.Lock()

        def spend():
            status, payload, _, _ = self.hit(
                "/api/execute", method="POST",
                body={"action_id": "astracradle.self-check",
                      "confirm_token": ct}, timeout=15)
            with lock:
                outcomes.append(status)

        threads = [threading.Thread(target=spend) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=25)
        wins = outcomes.count(200)
        if wins > 1:
            self.finding("logic/confirm-race-double-spend", "critical",
                         f"{wins}/12 racing spends succeeded on one token")
        elif wins == 0 and not any(c in outcomes for c in (429, 403, 401)):
            self.finding("logic/confirm-race-weird", "medium",
                         f"outcomes={outcomes}")
        # cancel whatever self-check task we (maybe) launched
        status, payload, _, _ = self.hit("/api/tasks", timeout=8)
        if status == 200:
            for t in json.loads(payload)["tasks"]:
                if (t.get("action_id") == "astracradle.self-check"
                        and t.get("status") == "running"):
                    self.hit("/api/cancel", method="POST",
                             body={"task_id": t["id"]})

        # 4) cooldown semantics: immediate re-submit of same read action
        #    (use a fresh action not yet used: scan-settings)
        c1, _, _, _ = self.hit("/api/execute", method="POST",
                               body={"action_id": "astracradle.scan-settings"})
        c2, p2, _, _ = self.hit("/api/execute", method="POST",
                                body={"action_id": "astracradle.scan-settings"})
        if c1 == 200 and c2 == 200:
            # both accepted — check they are different tasks (cooldown bypass)
            try:
                t1 = json.loads(p2)["task"]["id"]
                self.note(f"cooldown: two immediate accepts (ids differ check n/a)")
            except Exception:
                pass
            # two immediate 200s = cooldown not enforced → finding
            self.finding("logic/cooldown-bypass", "medium",
                         "two immediate submits of same action both accepted")
        elif c1 == 200 and c2 != 429:
            self.finding("logic/cooldown-weird", "medium", f"second → {c2}")

        # 5) cancel state confusion: cancel finished task, cancel twice
        status, payload, _, _ = self.hit("/api/tasks", timeout=8)
        done_id = None
        if status == 200:
            for t in json.loads(payload)["tasks"]:
                if t.get("status") in ("done", "failed") and \
                        (t.get("meta") or {}).get("source") != "feed":
                    done_id = t["id"]
                    break
        if done_id:
            s, p, _, _ = self.hit("/api/cancel", method="POST",
                                  body={"task_id": done_id})
            if s == 200 and b'"cancelled": true' in p:
                self.finding("logic/cancel-completed-true", "medium",
                             f"cancel of finished task {done_id} reported true")
            elif s not in (200, 400, 404, 429):
                self.finding("logic/cancel-completed-weird", "medium", f"→ {s}")

        # 6) task detail for feed tasks must be same-gated (no leak without token)
        s, p, _, _ = self.hit("/api/tasks", token="", use_token=False)
        if s == 200:
            self.finding("logic/tasks-open", "critical",
                         "task list readable without token")

        # 7) command channel policy: confirm-risk via typed command must refuse
        s, p, _, _ = self.hit("/api/command", method="POST",
                              body={"command": "run astracradle.full-discovery"})
        if s == 200 and b"queued" in p:
            self.finding("logic/command-confirm-skip", "critical",
                         "confirm-risk action queued via typed command")
        elif s == 200 and b"error" not in p:
            self.finding("logic/command-confirm-weird", "medium",
                         f"response: {p[:120]!r}")


if __name__ == "__main__":
    a = Logic("a07-logic", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
