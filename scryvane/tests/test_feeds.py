"""Feed engine tests — parsers, state machine, standalone degradation."""

from __future__ import annotations

import json
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.core.feeds import (  # noqa: E402
    FeedManager,
    FeedSpec,
    default_specs,
    parse_trivial,
    parse_widget_status,
)
from scryvane.core.registry import REGISTRY  # noqa: E402
from scryvane.tests import requires_astra  # noqa: E402
from scryvane.core.runner import TaskRecord  # noqa: E402
from scryvane.modules import astracradle  # noqa: E402

known = {m["id"] for m in REGISTRY.list_modules()}
if "astracradle" not in known:
    astracradle.register()


class TestParsers(unittest.TestCase):
    def test_widget_status_ok(self):
        out = json.dumps({
            "text": "✦ 94 · CPU 0% · RAM 26%",
            "tooltip": "AstraCradle v2.8.0\nHealth: 94/100",
            "class": "good",
            "percentage": 94,
        })
        rec = parse_widget_status(out)
        self.assertEqual(rec["health"], 94)
        self.assertEqual(rec["state"], "good")
        self.assertIn("94", rec["headline"])

    def test_widget_status_rejects_garbage(self):
        for bad in ["", "not json", "[]", '{"nope": 1}', '{"percentage": "high"}']:
            with self.assertRaises(Exception, msg=bad):
                parse_widget_status(bad)

    def test_trivial_parser_never_throws(self):
        self.assertEqual(parse_trivial("")["headline"], "")
        self.assertIn("hello", parse_trivial("hello\nworld")["headline"])


class _StubRunner:
    """Returns a pre-canned completed task — no real process spawned."""

    def __init__(self, stdout: str, status: str = "done") -> None:
        self.stdout = stdout
        self.status = status
        self.submitted = []

    def submit(self, action_id, args=None, source="ui", cooldown=True):
        self.submitted.append((action_id, source, cooldown))
        rec = TaskRecord(id="feedtask01", action_id=action_id, label="x",
                         argv_display="stub", started_at=0.0)
        return rec

    def wait(self, task_id, timeout=90.0):
        rec = TaskRecord(id="feedtask01", action_id="stub", label="x",
                         argv_display="stub", started_at=0.0,
                         finished_at=1.0, status=self.status,
                         stdout=self.stdout if self.status == "done" else "",
                         error="" if self.status == "done" else "boom")
        return rec


class TestFeedManager(unittest.TestCase):
    def _spec(self):
        return FeedSpec("ut-feed", "astracradle", "UT feed",
                        "astracradle.widget-status", 30.0,
                        parse_widget_status)

    def test_register_and_snapshot(self):
        fm = FeedManager(_StubRunner("{}"))
        fm.register(self._spec())
        snap = fm.snapshot()
        self.assertEqual(len(snap), 1)
        self.assertEqual(snap[0]["state"], "waiting")
        self.assertEqual(snap[0]["id"], "ut-feed")

    @requires_astra

    def test_tick_ok_parses_and_stores_history(self):
        payload = json.dumps({"text": "ok", "tooltip": "", "class": "good",
                              "percentage": 88})
        runner = _StubRunner(payload)
        fm = FeedManager(runner)
        fm.register(self._spec())
        fm._tick(fm._specs["ut-feed"])  # noqa: SLF001
        snap = fm.snapshot()[0]
        self.assertEqual(snap["state"], "ok")
        self.assertEqual(snap["data"]["health"], 88)
        self.assertEqual(len(snap["history"]), 1)
        # feed must bypass cooldown and be tagged as a feed source
        self.assertEqual(runner.submitted[0][1], "feed")
        self.assertFalse(runner.submitted[0][2])

    @requires_astra

    def test_tick_error_task_never_raises(self):
        fm = FeedManager(_StubRunner("", status="failed"))
        fm.register(self._spec())
        fm._tick(fm._specs["ut-feed"])  # noqa: SLF001
        snap = fm.snapshot()[0]
        self.assertEqual(snap["state"], "error")
        self.assertTrue(snap["last_error"])

    def test_tick_unavailable_module_degrades_without_spawn(self):
        runner = _StubRunner("{}")
        fm = FeedManager(runner)
        fm.register(self._spec())
        meta = REGISTRY._modules["astracradle"]  # noqa: SLF001
        old = meta["available"]
        try:
            meta["available"] = False
            fm._tick(fm._specs["ut-feed"])  # noqa: SLF001
            snap = fm.snapshot()[0]
            self.assertEqual(snap["state"], "unavailable")
            self.assertEqual(runner.submitted, [], "must not spawn when offline")
        finally:
            meta["available"] = old

    def test_default_specs_respect_env_floor(self):
        specs = default_specs(interval_s=5)
        self.assertGreaterEqual(specs[0].interval_s, 15.0)
        self.assertEqual(specs[0].module, "astracradle")


class TestStandaloneAvailability(unittest.TestCase):
    """Hub must refuse module actions cleanly when the program is absent."""

    def test_unavailable_module_refuses_actions(self):
        from scryvane.core.security import SecurityError
        meta = REGISTRY._modules["astracradle"]  # noqa: SLF001
        old = meta["available"]
        try:
            meta["available"] = False
            with self.assertRaises(SecurityError) as ctx:
                REGISTRY.get("astracradle.diagnose")
            self.assertEqual(ctx.exception.status, 403)
            self.assertIn("standalone", str(ctx.exception))
            # but listing still works (UI can explain the state)
            mods = {m["id"]: m for m in REGISTRY.list_modules()}
            self.assertFalse(mods["astracradle"]["available"])
            self.assertEqual(len(REGISTRY.list_actions("astracradle")), 20)
        finally:
            meta["available"] = old

    @requires_astra

    def test_available_module_still_works(self):
        act = REGISTRY.get("astracradle.diagnose")
        self.assertEqual(act.module, "astracradle")


if __name__ == "__main__":
    unittest.main(verbosity=2)
