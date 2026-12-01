"""FeedManager — module data pushed INTO Scryvane while programs stay minimized.

A feed is a periodic, hardened poll of a module's read-only action whose
output is parsed into a structured record the UI renders as a live card:

  * Feeds run on their own cadence (default 60 s), bypass the per-action
    cooldown (their interval is the throttle), and are tagged source="feed"
    so they never clutter the operator's task rail.
  * If a module's program is missing, its feed degrades to a calm
    "unavailable" state — Scryvane itself never depends on it.
  * Parsers must be total: any malformed output becomes an error record,
    never an exception that could kill the feed loop.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from typing import Any, Callable

from .registry import REGISTRY
from .runner import TaskRunner

Parser = Callable[[str], dict[str, Any]]


def parse_widget_status(stdout: str) -> dict[str, Any]:
    """Parse AstraCradle `--widget-status` JSON into a feed record."""
    data = json.loads(stdout)
    if not isinstance(data, dict) or "percentage" not in data:
        raise ValueError("unexpected widget-status shape")
    return {
        "health": int(data.get("percentage", 0)),
        "state": str(data.get("class", "unknown")),
        "headline": str(data.get("text", ""))[:200],
        "detail": str(data.get("tooltip", ""))[:600],
    }


def parse_trivial(stdout: str) -> dict[str, Any]:
    """Fallback parser: keep the first line as a headline."""
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    return {"headline": (lines[0] if lines else "")[:200]}


class FeedSpec:
    __slots__ = ("id", "module", "label", "action_id", "interval_s", "parser")

    def __init__(
        self,
        id: str,
        module: str,
        label: str,
        action_id: str,
        interval_s: float,
        parser: Parser,
    ) -> None:
        self.id = id
        self.module = module
        self.label = label
        self.action_id = action_id
        self.interval_s = interval_s
        self.parser = parser


class FeedManager:
    def __init__(self, runner: TaskRunner, history: int = 30) -> None:
        self.runner = runner
        self._lock = threading.Lock()
        self._specs: dict[str, FeedSpec] = {}
        self._state: dict[str, dict[str, Any]] = {}
        self._history: dict[str, deque[dict[str, Any]]] = {}
        self._history_len = history
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- registration -----------------------------------------------------
    def register(self, spec: FeedSpec) -> None:
        with self._lock:
            self._specs[spec.id] = spec
            self._history[spec.id] = deque(maxlen=self._history_len)
            self._state[spec.id] = {
                "id": spec.id,
                "module": spec.module,
                "label": spec.label,
                "state": "waiting",
                "data": {},
                "ts": 0.0,
                "interval_s": spec.interval_s,
                "last_error": "",
            }

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._run, name="scryvane-feeds", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5.0)

    # -- loop -------------------------------------------------------------
    def _module_ok(self, module_id: str) -> tuple[bool, str]:
        for m in REGISTRY.list_modules():
            if m["id"] == module_id:
                if not m.get("enabled", False):
                    return False, "disabled"
                if not m.get("available", True):
                    return False, "unavailable"
                return True, ""
        return False, "not-registered"

    def _run(self) -> None:
        # Stagger first ticks so feeds don't stampede at boot.
        first = True
        while not self._stop.is_set():
            specs = list(self._specs.values())
            for spec in specs:
                if self._stop.is_set():
                    break
                self._tick(spec)
                time.sleep(0.25)
            # sleep the remainder of the slowest interval
            interval = max((s.interval_s for s in specs), default=30.0)
            if first:
                first = False
                interval = min(interval, 5.0)   # quick first paint
            self._stop.wait(max(2.0, interval))

    def _tick(self, spec: FeedSpec) -> None:
        with self._lock:
            rec = dict(self._state[spec.id])
        ok, why = self._module_ok(spec.module)
        if not ok:
            rec.update(state=why, data={}, ts=time.time(),
                       last_error="" if why == "unavailable" else rec["last_error"])
            self._store(spec.id, rec)
            return
        try:
            task = self.runner.submit(
                spec.action_id, {}, source="feed", cooldown=False
            )
            done = self.runner.wait(task.id, timeout=90.0)
            if done.status != "done":
                rec.update(
                    state="error",
                    ts=time.time(),
                    last_error=(done.error or done.status)[:200],
                )
            else:
                data = spec.parser(done.stdout)
                rec.update(state="ok", data=data, ts=time.time(), last_error="")
        except Exception as exc:  # feed loop must never die
            rec.update(state="error", ts=time.time(),
                       last_error=f"{type(exc).__name__}"[:200])
        self._store(spec.id, rec)

    def _store(self, feed_id: str, rec: dict[str, Any]) -> None:
        with self._lock:
            self._state[feed_id] = rec
            if rec.get("state") == "ok":
                self._history[feed_id].append(
                    {"ts": rec["ts"], "data": dict(rec.get("data", {}))}
                )

    # -- reads ------------------------------------------------------------
    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for fid, rec in self._state.items():
                item = dict(rec)
                item["history"] = list(self._history.get(fid, []))
                out.append(item)
            return out


def default_specs(interval_s: float | None = None) -> list[FeedSpec]:
    iv = interval_s or float(os.environ.get("SCRYVANE_FEED_INTERVAL", "60"))
    return [
        FeedSpec(
            id="astracradle-health",
            module="astracradle",
            label="AstraCradle health",
            action_id="astracradle.widget-status",
            interval_s=max(15.0, iv),
            parser=parse_widget_status,
        ),
    ]
