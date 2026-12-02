"""Traceglass adapter tests.

The adapter turns a file inside someone else's checkout into command lines
Scryvane will execute, so the interesting cases are the hostile manifests:
each one must be rejected loudly (status ``connected`` + zero actions), never
registered as a working tile.
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
import sys
import tempfile
import unittest

from scryvane.core.registry import REGISTRY, Action
from scryvane.core.runner import TaskRunner
from scryvane.modules import traceglass as tg


class ManifestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="tg-")
        os.makedirs(os.path.join(self.root, "traceglass"), exist_ok=True)
        self._old_env = os.environ.get("SCRYVANE_TRACEGLASS_DIR")
        os.environ["SCRYVANE_TRACEGLASS_DIR"] = self.root
        self._saved_actions = dict(REGISTRY._actions)          # noqa: SLF001
        self._saved_modules = dict(REGISTRY._modules)          # noqa: SLF001

    def tearDown(self) -> None:
        if self._old_env is None:
            os.environ.pop("SCRYVANE_TRACEGLASS_DIR", None)
        else:
            os.environ["SCRYVANE_TRACEGLASS_DIR"] = self._old_env
        REGISTRY._actions = self._saved_actions                # noqa: SLF001
        REGISTRY._modules = self._saved_modules                # noqa: SLF001
        shutil.rmtree(self.root, ignore_errors=True)

    # -- helpers ---------------------------------------------------------
    def write(self, payload) -> None:
        with open(os.path.join(self.root, tg.MANIFEST_NAME), "w",
                  encoding="utf-8") as fh:
            if isinstance(payload, str):
                fh.write(payload)
            else:
                json.dump(payload, fh)

    def register(self):
        REGISTRY._actions.clear()                              # noqa: SLF001
        REGISTRY._modules.clear()                              # noqa: SLF001
        importlib.reload(tg)
        tg.register()
        mods = {m["id"]: m for m in REGISTRY.list_modules()}
        return mods[tg.MODULE_ID], REGISTRY.list_actions(tg.MODULE_ID)


class TestDiscovery(ManifestCase):
    def test_missing_checkout_is_unavailable_not_broken(self):
        os.environ["SCRYVANE_TRACEGLASS_DIR"] = "/nonexistent/Traceglass"
        mod, actions = self.register()
        self.assertFalse(mod["available"])
        self.assertEqual(mod["status"], "unavailable")
        self.assertEqual(actions, [])

    def test_checkout_without_manifest_exposes_nothing(self):
        mod, actions = self.register()
        self.assertTrue(mod["available"])
        self.assertEqual(mod["status"], "connected")
        self.assertEqual(actions, [])
        self.assertIn("no scryvane.module.json", mod["description"])

    def test_manifest_version_is_surfaced(self):
        self.write({"version": "2.4.1", "description": "finder", "actions": []})
        mod, _ = self.register()
        self.assertEqual(mod["version"], "2.4.1")
        self.assertEqual(mod["status"], "ready")


class TestManifestValidation(ManifestCase):
    def _reject(self, payload, needle=""):
        self.write(payload)
        mod, actions = self.register()
        self.assertEqual(actions, [], "hostile manifest produced actions")
        self.assertEqual(mod["status"], "connected")
        if needle:
            self.assertIn(needle, mod["description"])

    def test_good_manifest_registers_actions(self):
        self.write({"version": "1.0", "actions": [
            {"id": "find", "label": "Find", "description": "query things",
             "risk": "read", "argv": ["-m", "traceglass", "find", "{args.q}"],
             "args": [["q", "keyword", "what to look for"]], "tags": ["search"]},
            {"id": "deep", "label": "Deep", "risk": "confirm", "mutating": True,
             "argv": ["-m", "traceglass", "deep", "{args.q}"],
             "args": [["q", "identifier", "entity id"]]},
        ]})
        mod, actions = self.register()
        self.assertEqual(mod["status"], "ready")
        self.assertEqual([a["id"] for a in actions],
                         ["traceglass.find", "traceglass.deep"])
        self.assertEqual(actions[1]["risk"], "confirm")

    def test_shell_metacharacter_token_rejected(self):
        # note: "-n" is NOT here — a leading dash is legitimate (astracradle
        # exposes --diagnose); what must never pass is shell syntax or a path.
        for token in ("a;rm -rf /", "$(id)", "`id`", "a|b", "a&&b", "/etc/passwd",
                      "--config=/etc/x", "a b", "../x", "a\tb"):
            self._reject({"actions": [{"id": "x", "argv": ["-m", "tg", token]}]},
                         "unsafe argv token")

    def test_unknown_risk_rejected(self):
        self._reject({"actions": [{"id": "x", "risk": "harmless",
                                   "argv": ["-m", "tg"]}]}, "invalid risk")

    def test_bad_arg_kind_rejected(self):
        self._reject({"actions": [{"id": "x", "argv": ["-m", "tg"],
                                   "args": [["q", "shell", "doc"]]}]},
                     "invalid arg kind")

    def test_non_string_argv_rejected(self):
        self._reject({"actions": [{"id": "x", "argv": ["-m", 7]}]},
                     "non-string argv")

    def test_too_many_actions_rejected(self):
        self._reject({"actions": [{"id": f"a{i}", "argv": ["-m", "tg"]}
                                  for i in range(tg.MAX_ACTIONS + 1)]},
                     "too many actions")

    def test_oversized_manifest_rejected(self):
        self.write('{"actions": [], "pad": "' + "x" * (tg.MAX_MANIFEST_BYTES + 10) + '"}')
        mod, actions = self.register()
        self.assertEqual(actions, [])
        self.assertIn("too large", mod["description"])

    def test_malformed_json_rejected(self):
        self.write("{ this is not json")
        mod, actions = self.register()
        self.assertEqual(actions, [])
        self.assertIn("manifest", mod["description"])

    def test_non_object_manifest_rejected(self):
        self._reject(["nope"], "not an object")

    def test_timeout_is_clamped(self):
        self.write({"actions": [{"id": "x", "argv": ["-m", "tg"],
                                 "timeout_s": 100000}]})
        mod, actions = self.register()
        self.assertEqual(mod["status"], "ready")
        self.assertLessEqual(actions[0]["timeout_s"], 900)

    def test_actions_are_inert_without_a_checkout(self):
        self.write({"actions": [{"id": "x", "argv": ["-m", "tg"]}]})
        os.environ["SCRYVANE_TRACEGLASS_DIR"] = "/nonexistent/Traceglass"
        mod, actions = self.register()
        self.assertFalse(mod["available"])
        self.assertEqual(actions, [])


class TestReconnect(ManifestCase):
    """After a module checkout updates, adapters re-register in place."""

    def test_refresh_picks_up_a_new_manifest(self):
        self.write({"version": "1.0.0", "actions": [
            {"id": "find", "argv": ["-m", "traceglass", "find", "{args.q}"],
             "args": [["q", "keyword", "query"]]}]})
        mod, actions = self.register()
        self.assertEqual(mod["version"], "1.0.0")
        self.assertEqual([a["id"] for a in actions], ["traceglass.find"])

        # the checkout is updated underneath the running server
        self.write({"version": "2.0.0", "actions": [
            {"id": "locate", "argv": ["-m", "traceglass", "locate", "{args.q}"],
             "args": [["q", "keyword", "query"]]},
            {"id": "version", "argv": ["-m", "traceglass", "--version"]}]})

        from scryvane.core.server import refresh_modules

        refresh_modules()
        mod = {m["id"]: m for m in REGISTRY.list_modules()}["traceglass"]
        actions = REGISTRY.list_actions("traceglass")
        self.assertEqual(mod["version"], "2.0.0")
        self.assertEqual(sorted(a["id"] for a in actions),
                         ["traceglass.locate", "traceglass.version"])
        # the stale action is gone, not merely shadowed
        self.assertNotIn("traceglass.find", [a["id"] for a in actions])

    def test_refresh_survives_a_broken_manifest(self):
        self.write({"version": "1.0.0", "actions": [
            {"id": "find", "argv": ["-m", "traceglass", "find"]}]})
        self.register()
        self.write("{ broken json")
        from scryvane.core.server import refresh_modules

        refresh_modules()          # must not raise
        mod = {m["id"]: m for m in REGISTRY.list_modules()}["traceglass"]
        self.assertEqual(mod["status"], "connected")
        self.assertEqual(REGISTRY.list_actions("traceglass"), [])

    def test_clear_module_does_not_touch_other_modules(self):
        self.write({"version": "1.0.0", "actions": [
            {"id": "find", "argv": ["-m", "traceglass", "find"]}]})
        self.register()
        from scryvane.modules import system

        system.register(version="t")
        before = len(REGISTRY.list_actions("system"))
        REGISTRY.clear_module("traceglass")
        self.assertEqual(REGISTRY.list_actions("traceglass"), [])
        self.assertEqual(len(REGISTRY.list_actions("system")), before)


if __name__ == "__main__":
    unittest.main()


class TestModuleInterpreter(ManifestCase):
    """A module may name its own python — but only a real one, inside itself.

    TraceGlass is a Typer/FastAPI app with third-party dependencies, so it is
    driven through its own virtualenv. A venv's ``bin/python`` is a symlink out
    to the system interpreter, which is exactly the case a naive "must resolve
    inside the checkout" rule would reject.
    """

    def _venv_like(self, name: str = ".venv/bin/python") -> str:
        """Create a python-shaped symlink inside the checkout, like a venv does."""
        target = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        os.symlink(os.path.realpath(sys.executable), target)
        return target

    def test_venv_symlink_is_accepted(self):
        self._venv_like()
        got = tg._interpreter_for(self.root, {"python": ".venv/bin/python"})
        self.assertEqual(got, os.path.join(self.root, ".venv", "bin", "python"))

    def test_absolute_path_inside_checkout_is_accepted(self):
        target = self._venv_like()
        self.assertEqual(
            tg._interpreter_for(self.root, {"python": target}), target)

    def test_escape_is_rejected(self):
        self.assertIsNone(
            tg._interpreter_for(self.root, {"python": "../../bin/sh"}))
        self.assertIsNone(
            tg._interpreter_for(self.root, {"python": "/bin/sh"}))

    def test_symlink_to_a_non_python_is_rejected(self):
        target = os.path.join(self.root, ".venv/bin/python")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        os.symlink("/bin/sh", target)
        self.assertIsNone(
            tg._interpreter_for(self.root, {"python": ".venv/bin/python"}))

    def test_missing_or_bogus_python_is_ignored(self):
        self.assertIsNone(
            tg._interpreter_for(self.root, {"python": ".venv/bin/python"}))
        self.assertIsNone(tg._interpreter_for(self.root, {"python": 42}))
        self.assertIsNone(tg._interpreter_for(self.root, {"python": "   "}))
        self.assertIsNone(tg._interpreter_for(self.root, {}))

    def test_manifest_python_reaches_the_action(self):
        self._venv_like()
        self.write({"version": "9.9.9", "python": ".venv/bin/python",
                    "actions": [{"id": "version", "argv": ["-m", "x", "version"]}]})
        _, actions = self.register()
        self.assertTrue(actions)
        self.assertEqual(actions[0]["python"],
                         os.path.join(self.root, ".venv", "bin", "python"))

    def test_runner_reraises_a_rejected_interpreter_to_its_own(self):
        runner = TaskRunner(project_dir=self.root)
        act = Action(id="t", module=tg.MODULE_ID, label="t", description="",
                     risk="read", argv=("-m", "traceglass", "version"),
                     python=os.path.join(self.root, ".venv/bin/python"),
                     pythonpath=(self.root,))
        # not created yet -> fall back, never run an arbitrary binary
        self.assertEqual(runner._interpreter(act), sys.executable)
        self._venv_like()
        self.assertEqual(runner._interpreter(act),
                         os.path.join(self.root, ".venv", "bin", "python"))
        # symlinked to a shell -> still refuses
        os.unlink(act.python)
        os.symlink("/bin/sh", act.python)
        self.assertEqual(runner._interpreter(act), sys.executable)
