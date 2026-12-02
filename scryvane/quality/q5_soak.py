"""Q5 — SOAK / ENDURANCE TESTING.

Slow-burn leaks only appear over minutes: memory creep, fd creep, thread
creep, task-history creep, orphaned child processes. This stage holds a modest
steady load (default 90 s) and samples the server's /proc every 5 s.

Run:  python3 scryvane/quality/q5_soak.py [--url URL] [--pid PID] [--seconds N]
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    Reporter, Rig, alive, extract_token, request,
)

SAMPLE_EVERY = 5.0


def _proc_stats(pid: int) -> dict:
    out = {"rss": 0.0, "fds": -1, "threads": -1}
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                if k.strip() == "VmRSS":
                    out["rss"] = float(v.split()[0]) / 1024.0
                elif k.strip() == "Threads":
                    out["threads"] = int(v.strip())
        out["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
    except Exception:
        pass
    return out


def _descendants(pid: int) -> set[int]:
    """Every live descendant of `pid`, read straight from /proc."""
    children: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", encoding="utf-8", errors="replace") as fh:
                fields = fh.read().rsplit(")", 1)[-1].split()
            ppid = int(fields[1])
        except (OSError, IndexError, ValueError):
            continue
        children.setdefault(ppid, []).append(int(entry))
    out: set[int] = set()
    stack = list(children.get(pid, []))
    while stack:
        child = stack.pop()
        if child in out:
            continue
        out.add(child)
        stack.extend(children.get(child, []))
    return out


def _module_children(server_pid: int | None) -> int:
    """Live `-m astracradle` processes that belong to *this* server.

    Scoped on purpose: a machine-global `pgrep astracradle` also counts the
    operator's own hub, another rig, or a scrutineer's shell — which produced a
    phantom "orphaned child" finding while the real cause was a live preview
    server doing its normal feed polling.
    """
    if not server_pid:
        return 0
    count = 0
    for pidd in _descendants(server_pid):
        try:
            with open(f"/proc/{pidd}/cmdline", "rb") as fh:
                cmd = fh.read().replace(b"\x00", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if "-m astracradle" in cmd or "astracradle/" in cmd:
            count += 1
    return count


def main() -> int:
    args = sys.argv[1:]
    base = None
    pid = None
    seconds = 90.0
    for i, a in enumerate(args):
        if a == "--url":
            base = args[i + 1]
        elif a == "--pid":
            pid = int(args[i + 1])
        elif a == "--seconds":
            seconds = float(args[i + 1])

    rep = Reporter("q5-soak")
    rig = None
    if base is None:
        rig = Rig(label="q5").start()
        base = rig.base
        pid = rig.pid
    token = rig.token if rig else extract_token(request(base + "/")[1])

    stop = time.time() + seconds
    samples: list[dict] = []
    errors: list[str] = []
    lock = threading.Lock()
    task_peak = 0

    def worker(kind: int) -> None:
        nonlocal task_peak
        i = 0
        while time.time() < stop:
            i += 1
            if kind == 0:
                st, payload, _ = request(base + "/api/status", token=token, timeout=15)
            elif kind == 1:
                st, payload, _ = request(base + "/", timeout=15)
            elif kind == 2:
                st, payload, _ = request(base + "/api/command", method="POST",
                                         body={"command": "status"}, token=token,
                                         timeout=15)
            else:
                st, payload, _ = request(base + "/api/tasks", token=token, timeout=15)
                if st == 200:
                    try:
                        task_peak = max(task_peak, len(json.loads(payload)["tasks"]))
                    except Exception:
                        pass
            if st == 0 or st >= 500:
                with lock:
                    errors.append(f"kind{kind} status={st} {payload[:70]!r}")
            time.sleep(0.5 + 0.15 * kind)

    try:
        # exercise the subprocess path a few times (spawn/collect/kill)
        for _ in range(3):
            request(base + "/api/execute", method="POST", token=token,
                    body={"action_id": "astracradle.widget-status"}, timeout=20)
            time.sleep(2.0)

        threads = [threading.Thread(target=worker, args=(k,)) for k in range(4)]
        for t in threads:
            t.start()

        next_sample = time.time() + SAMPLE_EVERY
        executed = 0
        while time.time() < stop:
            time.sleep(0.5)
            if time.time() >= next_sample:
                next_sample += SAMPLE_EVERY
                stats = _proc_stats(pid) if pid else {"rss": 0, "fds": -1, "threads": -1}
                samples.append({"t": round(time.time() - (stop - seconds), 1), **stats})
                # keep the child-process path warm without hammering cooldowns
                if executed < 6 and len(samples) % 3 == 0:
                    request(base + "/api/execute", method="POST", token=token,
                            body={"action_id": "astracradle.widget-status"},
                            timeout=20)
                    executed += 1

        for t in threads:
            t.join(timeout=30)

        if not rig and pid:
            samples.append({"t": seconds, **_proc_stats(pid)})

        rss = [s["rss"] for s in samples if s["rss"]]
        fds = [s["fds"] for s in samples if s["fds"] > 0]
        th = [s["threads"] for s in samples if s["threads"] > 0]
        rep.bump("soak_samples", len(samples))
        if rss:
            quarter = rss[max(1, len(rss) // 4):]
            drift = max(quarter) - min(quarter) if len(quarter) > 1 else 0
            growth = rss[-1] - rss[0]
            rep.note(f"rss start {rss[0]:.1f} MB → end {rss[-1]:.1f} MB "
                     f"(growth {growth:+.1f}, late-window drift {drift:.1f} MB)")
            if growth > 25:
                rep.finding("soak/memory-leak", "high",
                            f"RSS grew {growth:.0f} MB over the soak")
            elif drift > 8:
                rep.finding("soak/memory-creep", "medium",
                            f"steady upward drift of {drift:.1f} MB in the late window")
        if fds:
            rep.note(f"fds {fds[0]} → {fds[-1]}")
            if fds[-1] - fds[0] > 15:
                rep.finding("soak/fd-leak", "high",
                            f"fd count grew {fds[-1] - fds[0]} over the soak")
        if th:
            rep.note(f"threads {th[0]} → {th[-1]}")
            if th[-1] - th[0] > 25:
                rep.finding("soak/thread-leak", "medium",
                            f"thread count grew {th[-1] - th[0]} over the soak")
        if task_peak > 105:
            rep.finding("soak/task-growth", "high",
                        f"task list peaked at {task_peak} (history cap is 100)")
        with lock:
            for detail in errors[:6]:
                rep.finding("soak/error", "high", detail)
        lingering = _module_children(pid)
        rep.bump("astracradle_procs_at_end", max(0, lingering))
        if lingering > 0:
            rep.finding("soak/orphan-children", "high",
                        f"{lingering} astracradle process(es) still alive after soak")
        if not alive(base):
            rep.finding("soak/server-dead", "critical",
                        "server died during the soak")
    finally:
        if rig:
            rig.stop()
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
