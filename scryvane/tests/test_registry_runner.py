"""Registry + runner tests — argv building, policy, execution, caps."""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.core.registry import REGISTRY, Action  # noqa: E402
from scryvane.core.runner import TaskRunner, _sanitize_output  # noqa: E402
from scryvane.core.security import SecurityError  # noqa: E402
from scryvane.modules import astracradle, traceglass  # noqa: E402
from scryvane.tests import requires_astra  # noqa: E402


def _ensure_modules():
    known = {m["id"] for m in REGISTRY.list_modules()}
    if "astracradle" not in known:
        astracradle.register()
    if "traceglass" not in known:
        traceglass.register()
    if "system" not in known:
        from scryvane.modules import system

        system.register(version="test")


_ensure_modules()


class TestRegistry(unittest.TestCase):
    def test_modules_registered(self):
        from scryvane.core.module_path import ASTRACRADLE, TRACEGLASS

        mods = {m["id"]: m for m in REGISTRY.list_modules()}
        self.assertTrue(mods["astracradle"]["enabled"])
        # Traceglass is a first-class module now: enabled, and its availability
        # must agree with what the shared resolver reports (no guessing).
        self.assertTrue(mods["traceglass"]["enabled"])
        self.assertEqual(mods["traceglass"]["available"], TRACEGLASS.available())
        self.assertIn(mods["traceglass"]["status"], ("ready", "connected", "unavailable"))
        # The core module (self-update) is always present.
        self.assertIn("system", mods)
        self.assertTrue(mods["system"]["enabled"])

    @requires_astra

    def test_action_lookup_validates(self):
        a = REGISTRY.get("astracradle.diagnose")
        self.assertEqual(a.risk, "read")
        for bad in [
            "astracradle.diagnose;id",
            "Astracradle.diagnose",
            "astracradle/nope",
            "nodot",
            "a.b.c",
            "../diagnose",
            "",
        ]:
            with self.assertRaises(SecurityError, msg=bad):
                REGISTRY.get(bad)

    def test_disabled_module_blocks_actions(self):
        # traceglass has no actions yet, but lookup of a fabricated id on the
        # disabled module must fail closed (unknown action → 404 SecurityError).
        with self.assertRaises(SecurityError):
            REGISTRY.get("traceglass.find")

    def test_blocked_action_still_visible(self):
        ids = {a["id"]: a["risk"] for a in REGISTRY.list_actions("astracradle")}
        self.assertEqual(ids["astracradle.uninstall"], "blocked")
        self.assertEqual(ids["astracradle.wifi-optimize"], "blocked")

    def test_dangerous_flags_not_registered(self):
        # The truly destructive flags must not exist as runnable actions.
        registered = " ".join(a["id"] for a in REGISTRY.list_actions())
        for forbidden in ("delete-data", "import-profile", "setup-reboot",
                          "install-deps", "uninstall-package"):
            self.assertNotIn(forbidden, registered)


class TestArgvBuilding(unittest.TestCase):
    def setUp(self):
        self.runner = TaskRunner(project_dir=str(Path(__file__).resolve().parents[2]))

    @requires_astra

    def test_static_argv(self):
        act = REGISTRY.get("astracradle.diagnose")
        argv = self.runner._build_argv(act, {})
        self.assertEqual(argv[1:3], ["-m", "astracradle"])
        self.assertIn("--diagnose", argv)

    @requires_astra

    def test_keyword_substitution_validated(self):
        act = REGISTRY.get("astracradle.help-topic")
        argv = self.runner._build_argv(act, {"keyword": "boot"})
        self.assertIn("boot", argv)

    @requires_astra

    def test_keyword_injection_blocked(self):
        act = REGISTRY.get("astracradle.help-topic")
        for evil in ["boot;id", "$(reboot)", "a`b`", "a|b", "a&&b", "../x"]:
            with self.assertRaises(SecurityError, msg=evil):
                self.runner._build_argv(act, {"keyword": evil})

    @requires_astra

    def test_missing_required_arg(self):
        act = REGISTRY.get("astracradle.help-topic")
        with self.assertRaises(SecurityError):
            self.runner._build_argv(act, {})

    def test_sanitize_output(self):
        raw = b"\x1b[2J\x1b[1;31mBOOM\x1b[0m\n\x07line2\r\n\x00end"
        out = _sanitize_output(raw)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertNotIn("\x00", out)
        self.assertIn("BOOM", out)
        self.assertIn("line2", out)
        self.assertIn("end", out)
        # the whole escape SEQUENCE must be gone, not just the ESC byte
        # (mutation testing proved this was previously untested)
        self.assertNotIn("[1;31m", out)
        self.assertNotIn("[2J", out)
        self.assertNotIn("]0;", out)


class TestExecution(unittest.TestCase):
    """Real spawns against AstraCradle's trivial -V flag (fast, read-only)."""

    @classmethod
    def setUpClass(cls):
        cls.runner = TaskRunner(project_dir=str(Path(__file__).resolve().parents[2]))
        # register a fast test-only action using the real registry
        cls.test_id = "astracradle.test-version"
        REGISTRY.register_action(
            Action(
                id="test-version",
                module="astracradle",
                label="test version",
                description="internal fast action",
                risk="read",
                argv=("-m", "astracradle", "-V"),
                pythonpath=astracradle.PYTHONPATH,
                timeout_s=30,
            )
        )

    @classmethod
    def tearDownClass(cls):
        with REGISTRY._lock:  # noqa: SLF001 — test cleanup
            REGISTRY._actions.pop(cls.test_id, None)

    @requires_astra

    def test_successful_run(self):
        # Alphabetical test order may leave a fresh cooldown from the
        # cooldown test — clear it for this assertion.
        self.runner._cooldowns.pop(self.test_id, None)  # noqa: SLF001
        task = self.runner.submit(self.test_id, {})
        done = self.runner.wait(task.id, timeout=40)
        self.assertEqual(done.status, "done")
        self.assertIn("AstraCradle", done.stdout)
        self.assertEqual(done.exit_code, 0)

    def test_blocked_action_refused(self):
        with self.assertRaises(SecurityError):
            self.runner.submit("astracradle.uninstall", {})

    def test_unknown_action_refused(self):
        with self.assertRaises(SecurityError):
            self.runner.submit("astracradle.nope", {})

    @requires_astra

    def test_cooldown_enforces_gap(self):
        t1 = self.runner.submit(self.test_id, {})
        self.runner.wait(t1.id, timeout=40)
        with self.assertRaises(SecurityError):
            self.runner.submit(self.test_id, {})   # within 1.5 s cooldown

    def test_shutdown_kills_running_children(self):
        """A restart must not orphan a task's process group."""
        import os
        import time as _t

        tmp = tempfile.mkdtemp()
        script = os.path.join(tmp, "sleeper.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("import time\ntime.sleep(120)\n")
        # the core module is available in every deployment, so this test runs
        # in a bare clone too (an astracradle-hosted action would skip)
        REGISTRY.register_action(Action(
            id="sleeper", module="system", label="sleeper",
            description="sleeps", risk="read",
            argv=("-m", "sleeper"), timeout_s=180, pythonpath=(tmp,),
        ))
        try:
            task = self.runner.submit("system.sleeper", {})
            for _ in range(40):
                if self.runner.get_task(task.id).pid:
                    break
                _t.sleep(0.05)
            pid = self.runner.get_task(task.id).pid
            self.assertTrue(pid, "child never spawned")
            self.assertTrue(os.path.exists(f"/proc/{pid}"))
            killed = self.runner.shutdown()
            self.assertGreaterEqual(killed, 1)
            deadline = _t.time() + 5
            while _t.time() < deadline and os.path.exists(f"/proc/{pid}"):
                _t.sleep(0.05)
            self.assertFalse(os.path.exists(f"/proc/{pid}"),
                             "child survived shutdown")
        finally:
            REGISTRY._actions.pop("system.sleeper", None)  # noqa: SLF001
            shutil.rmtree(tmp, ignore_errors=True)

    def test_task_id_validation(self):
        for bad in ["../x", "A" * 41, "abc;id", ""]:
            with self.assertRaises(SecurityError, msg=bad):
                self.runner.get_task(bad)

    def test_env_is_minimal(self):
        import os
        import subprocess
        import sys as _sys
        import tempfile
        from scryvane.core.runner import _minimal_env

        # Layout-independent: use a real temp dir rather than a repo-relative
        # name, which only resolved when the checkout lived inside the repo.
        tmp = tempfile.mkdtemp()
        env = _minimal_env((tmp,))
        self.assertNotIn("SCRYVANE_TOKEN", env)
        # credential-ish names must not pass through
        for k in env:
            self.assertFalse(k.endswith("_KEY") or k.endswith("_TOKEN") or k == "AWS_SECRET_ACCESS_KEY")
        self.assertIn("PYTHONPATH", env)
        # and the child actually gets ONLY these keys
        out = subprocess.check_output(
            [_sys.executable, "-c", "import os;print(','.join(sorted(os.environ)))"],
            env=env, text=True,
        ).strip()
        self.assertEqual(
            set(out.split(",")),
            {"HOME", "LANG", "LC_ALL", "PATH", "PYTHONPATH", "PYTHONUNBUFFERED",
             "PYTHONDONTWRITEBYTECODE", "TERM"},
        )
        self.assertEqual(env["PYTHONPATH"], tmp)
        # a path that does not exist must be dropped, never exported
        self.assertNotIn("PYTHONPATH", _minimal_env(("/nonexistent/scryvane-x",)))
        os.rmdir(tmp)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestConfirmSemantics(unittest.TestCase):
    """Replays must never destroy the owner's legitimately pending confirm."""

    def setUp(self):
        from scryvane.core.registry import PendingConfirm
        import time as _t
        self.tok = "ut-confirm-1"
        REGISTRY.put_confirm(
            self.tok,
            PendingConfirm("astracradle.self-check", self.tok,
                           _t.time() + 60, {"args": {}}),
        )

    def tearDown(self):
        REGISTRY.pop_confirm(self.tok)

    def test_mismatch_leaves_pending_intact(self):
        self.assertIsNone(REGISTRY.take_confirm(self.tok, "astracradle.fix-safe", {}))
        self.assertIsNone(REGISTRY.take_confirm(self.tok, "astracradle.self-check",
                                                {"keyword": "x"}))
        # still spendable by the legitimate flow
        p = REGISTRY.take_confirm(self.tok, "astracradle.self-check", {})
        self.assertIsNotNone(p)

    def test_double_spend(self):
        self.assertIsNotNone(REGISTRY.take_confirm(self.tok, "astracradle.self-check", {}))
        self.assertIsNone(REGISTRY.take_confirm(self.tok, "astracradle.self-check", {}))

    def test_expired_rejected_and_swept(self):
        import time as _t
        from scryvane.core.registry import PendingConfirm
        tok = "ut-confirm-exp"
        REGISTRY.put_confirm(tok, PendingConfirm("astracradle.self-check", tok,
                                                 _t.time() - 1, {"args": {}}))
        self.assertIsNone(REGISTRY.take_confirm(tok, "astracradle.self-check", {}))
        # expired entry was swept
        self.assertIsNone(REGISTRY.pop_confirm(tok))


class TestTaskHistoryBound(unittest.TestCase):
    """S1 regression: the task history prune loop must actually run.

    A deque(maxlen=N) evicts silently, so the old prune loop could never
    fire and TaskRunner._tasks grew without bound over a long session.
    """

    ACTION_ID = "astracradle.hist-version"

    def setUp(self):
        REGISTRY.register_action(
            Action(
                id="hist-version",
                module="astracradle",
                label="history bound probe",
                description="internal fast action",
                risk="read",
                argv=("-m", "astracradle", "-V"),
                pythonpath=astracradle.PYTHONPATH,
                timeout_s=30,
            )
        )
        self.runner = TaskRunner(project_dir=str(Path(__file__).resolve().parents[2]))

    def tearDown(self):
        with REGISTRY._lock:  # noqa: SLF001
            REGISTRY._actions.pop(self.ACTION_ID, None)

    @requires_astra

    def test_history_is_pruned(self):
        from scryvane.core.runner import MAX_TASK_HISTORY
        for i in range(MAX_TASK_HISTORY + 40):
            tid = f"stale{i:04d}"
            self.runner._order.append(tid)
            self.runner._tasks[tid] = object()
        task = self.runner.submit(self.ACTION_ID, {})
        self.runner.wait(task.id, timeout=40)
        with self.runner._lock:
            self.assertLessEqual(len(self.runner._tasks), MAX_TASK_HISTORY,
                                 "task dict must stay bounded by history cap")
            self.assertLessEqual(len(self.runner._order), MAX_TASK_HISTORY)
            self.assertNotIn("stale0000", self.runner._tasks,
                             "oldest entries must be pruned")
            self.assertIn(task.id, self.runner._tasks)
