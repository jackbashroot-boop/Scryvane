"""Q4 — STRESS TESTING.

Pushes the server past its comfortable operating range and watches what breaks
first: latency cliffs, 5xx, transport failures, memory/fd/thread growth.

Three phases: saturated concurrency → connection burst → sustained mixed load.

Run:  python3 scryvane/quality/q4_stress.py [--url URL] [--pid PID]
"""

from __future__ import annotations

import sys
from pathlib import Path
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    Reporter, Rig, alive, extract_token, request,
)

THREADS = 24
PER_THREAD = 24


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


def phase_concurrency(rep: Reporter, base: str, token: str) -> list[float]:
    lat: list[float] = []
    errors: list[tuple[int, str]] = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        local_lat: list[float] = []
        local_err: list[tuple[int, str]] = []
        for i in range(PER_THREAD):
            pick = i % 4
            if pick == 0:
                url, method, body = base + "/api/status", "GET", None
            elif pick == 1:
                url, method, body = base + "/api/command", "POST", {"command": "help"}
            elif pick == 2:
                url, method, body = base + "/", "GET", None
            else:
                url, method, body = base + "/api/tasks", "GET", None
            t0 = time.perf_counter()
            st, payload, _ = request(url, method=method, body=body,
                                     token=token if "api/" in url else None,
                                     timeout=20)
            local_lat.append((time.perf_counter() - t0) * 1000)
            if st == 0 or st >= 500:
                local_err.append((st, payload[:80].decode(errors="replace")))
        with lock:
            lat.extend(local_lat)
            errors.extend(local_err)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
    t0 = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    elapsed = time.time() - t0

    rep.bump("stress_requests", len(lat))
    rep.note(f"concurrency phase: {len(lat)} req in {elapsed:.1f}s "
             f"({len(lat) / max(elapsed, 0.01):.0f} rps), "
             f"p50={_percentile(lat, 50):.0f}ms p95={_percentile(lat, 95):.0f}ms "
             f"p99={_percentile(lat, 99):.0f}ms")
    for st, detail in errors[:6]:
        rep.finding("stress/broke", "critical" if st == 0 else "high",
                    f"under concurrency: status={st} {detail}")
    if _percentile(lat, 99) > 8000:
        rep.finding("stress/latency-cliff", "medium",
                    f"p99 {_percentile(lat, 99):.0f}ms under {THREADS}-way load")
    return lat


def phase_burst(rep: Reporter, base: str) -> None:
    results: list[int] = []
    lock = threading.Lock()
    barrier = threading.Barrier(120, timeout=30)

    def worker() -> None:
        try:
            barrier.wait()
        except Exception:
            pass
        st, _, _ = request(base + "/style.css", timeout=20)
        with lock:
            results.append(st)

    threads = [threading.Thread(target=worker) for _ in range(120)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    rep.bump("burst_requests", len(results))
    bad = [s for s in results if s == 0 or s >= 500]
    rep.note(f"burst: {len(results)} simultaneous, "
             f"200s={results.count(200)} 429s={results.count(429)} "
             f"broken={len(bad)}")
    if bad:
        rep.finding("stress/burst-broke", "high",
                    f"{len(bad)} of {len(results)} simultaneous connections broke")
    if not results:
        rep.finding("stress/burst-empty", "high", "burst produced no responses")


def phase_sustained(rep: Reporter, base: str, token: str, seconds: float = 12.0) -> None:
    stop = time.time() + seconds
    lat: list[float] = []
    errors = 0
    lock = threading.Lock()

    def worker() -> None:
        nonlocal errors
        local: list[float] = []
        local_err = 0
        while time.time() < stop:
            t0 = time.perf_counter()
            st, payload, _ = request(base + "/api/status", token=token, timeout=15)
            local.append((time.perf_counter() - t0) * 1000)
            if st == 0 or st >= 500:
                local_err += 1
            time.sleep(0.05)
        with lock:
            lat.extend(local)
            errors += local_err

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=seconds + 30)
    rep.bump("sustained_requests", len(lat))
    rep.note(f"sustained {seconds:.0f}s: {len(lat)} req "
             f"({len(lat) / seconds:.0f} rps), errors={errors}, "
             f"p95={_percentile(lat, 95):.0f}ms")
    if errors:
        rep.finding("stress/sustained-errors", "high",
                    f"{errors} failures during sustained load")


def main() -> int:
    args = sys.argv[1:]
    base = None
    pid = None
    for i, a in enumerate(args):
        if a == "--url":
            base = args[i + 1]
        elif a == "--pid":
            pid = int(args[i + 1])
    rep = Reporter("q4-stress")
    rig = None
    if base is None:
        rig = Rig(label="q4").start()
        base = rig.base
        pid = rig.pid
    token = rig.token if rig else extract_token(request(base + "/")[1])
    rig_metrics = rig or Rig(port=0)
    if rig is None:
        rig_metrics.proc = None
        rig_metrics.pid_override = pid

    def metrics() -> tuple[float, int, int]:
        if rig is not None:
            return rig.rss_mb(), rig.fds(), rig.threads()
        try:
            import os
            with open(f"/proc/{pid}/status") as fh:
                status = {}
                for line in fh:
                    k, _, v = line.partition(":")
                    status[k.strip()] = v.strip()
            rss = float(status.get("VmRSS", "0 kB").split()[0]) / 1024
            threads_n = int(status.get("Threads", 0))
            fds = len(os.listdir(f"/proc/{pid}/fd"))
            return rss, fds, threads_n
        except Exception:
            return 0.0, -1, -1

    rss0, fd0, th0 = metrics()
    try:
        # warm up so first-hit compile costs don't pollute the sample
        for _ in range(20):
            request(base + "/api/status", token=token)
        rss0, fd0, th0 = metrics()
        phase_concurrency(rep, base, token)
        phase_burst(rep, base)
        phase_sustained(rep, base, token)
        time.sleep(2.0)
        rss1, fd1, th1 = metrics()
        rep.note(f"rss {rss0:.1f}→{rss1:.1f} MB · fd {fd0}→{fd1} · "
                 f"threads {th0}→{th1}")
        if rss1 - rss0 > 80:
            rep.finding("stress/memory-growth", "high",
                        f"RSS grew {rss1 - rss0:.0f} MB under stress")
        if fd0 > 0 and fd1 - fd0 > 60:
            rep.finding("stress/fd-growth", "high",
                        f"fd count grew {fd1 - fd0} under stress")
        if th0 > 0 and th1 - th0 > 80:
            rep.finding("stress/thread-growth", "medium",
                        f"thread count grew {th1 - th0} under stress")
        if not alive(base):
            rep.finding("stress/server-dead", "critical",
                        "server did not survive the stress round")
    finally:
        if rig:
            rig.stop()
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
