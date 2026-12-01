"""Linux /proc telemetry sampler — stdlib only, negligible overhead.

A single daemon thread samples CPU/memory/load once per second into a
fixed-size ring buffer. Endpoints read the latest sample; no subprocess,
no psutil, no polling from request handlers.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from typing import Any

_BOOT_TIME_TICKS: int | None = None


def _read_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _boot_time_ticks() -> int:
    """Parse btime (seconds) from /proc/stat; convert to clock ticks."""
    global _BOOT_TIME_TICKS
    if _BOOT_TIME_TICKS is None:
        hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        btime = 0
        for line in _read_file("/proc/stat").splitlines():
            if line.startswith("btime "):
                btime = int(line.split()[1])
                break
        _BOOT_TIME_TICKS = btime * hz
    return _BOOT_TIME_TICKS


def _cpu_counters() -> tuple[int, int]:
    """Return (total_jiffies, idle_jiffies) across all CPUs."""
    line = _read_file("/proc/stat").splitlines()[0]  # "cpu  ..."
    parts = line.split()
    vals = [int(x) for x in parts[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)  # idle + iowait
    return sum(vals), idle


def _meminfo() -> dict[str, int]:
    out: dict[str, int] = {}
    for line in _read_file("/proc/meminfo").splitlines():
        key, _, rest = line.partition(":")
        fields = rest.split()
        if fields:
            try:
                out[key] = int(fields[0]) * 1024  # kB -> bytes
            except ValueError:
                pass
    return out


def sample() -> dict[str, Any]:
    """Take one instantaneous sample from /proc (cheap: ~4 file reads)."""
    total, idle = _cpu_counters()
    mem = _meminfo()
    mem_total = mem.get("MemTotal", 0)
    mem_avail = mem.get("MemAvailable", 0)
    try:
        load1, load5, load15 = os.getloadavg()
    except OSError:
        load1 = load5 = load15 = 0.0
    try:
        uptime_s = time.time() - (_boot_time_ticks() / os.sysconf("SC_CLK_TCK"))
    except Exception:
        uptime_s = 0.0
    return {
        "ts": time.time(),
        "cpu_total": total,
        "cpu_idle": idle,
        "mem_total": mem_total,
        "mem_used": mem_total - mem_avail,
        "mem_available": mem_avail,
        "swap_total": mem.get("SwapTotal", 0),
        "swap_used": mem.get("SwapTotal", 0) - mem.get("SwapFree", 0),
        "load1": round(load1, 2),
        "load5": round(load5, 2),
        "load15": round(load15, 2),
        "uptime_s": int(uptime_s),
    }


class TelemetrySampler:
    """Background 1 Hz sampler with a 60-sample (≈1 min) history."""

    def __init__(self, interval: float = 1.0, history: int = 60) -> None:
        self.interval = interval
        self._history: deque[dict[str, Any]] = deque(maxlen=history)
        self._lock = threading.Lock()
        self._prev: dict[str, Any] | None = None
        self._latest: dict[str, Any] = {}
        self._cpu_pct: float = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- internal ---------------------------------------------------------
    def _tick(self) -> None:
        cur = sample()
        prev, self._prev = self._prev, cur
        cpu_pct = 0.0
        if prev is not None:
            dt = cur["cpu_total"] - prev["cpu_total"]
            di = cur["cpu_idle"] - prev["cpu_idle"]
            if dt > 0:
                cpu_pct = max(0.0, min(100.0, (1.0 - di / dt) * 100.0))
        cur["cpu_pct"] = round(cpu_pct, 1)
        with self._lock:
            self._latest = cur
            self._history.append(
                {"ts": cur["ts"], "cpu": cur["cpu_pct"], "mem": cur["mem_used"]}
            )

    def _run(self) -> None:
        # Prime once immediately, then at interval.
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception:
                # /proc vanished mid-read (container quirks) — skip this tick.
                pass
            self._stop.wait(self.interval)

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="scryvane-telemetry", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3.0)

    # -- reads ------------------------------------------------------------
    def latest(self) -> dict[str, Any]:
        with self._lock:
            if not self._latest:
                self._tick()
                return dict(self._latest)
            return dict(self._latest)

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)

    def snapshot(self) -> dict[str, Any]:
        latest = self.latest()
        cpu_pct = latest.pop("cpu_pct", 0.0)
        latest.pop("cpu_total", None)
        latest.pop("cpu_idle", None)
        return {
            "cpu_pct": cpu_pct,
            "mem_pct": round(
                100.0 * latest["mem_used"] / latest["mem_total"], 1
            )
            if latest["mem_total"]
            else 0.0,
            "history": self.history(),
            **latest,
        }
