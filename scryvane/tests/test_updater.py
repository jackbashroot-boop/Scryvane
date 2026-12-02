"""Tests for the automatic update engine.

These exercise real `git` against throwaway repositories in a temp dir: the
engine's whole job is to move a worktree, and a mocked git would test nothing.
The dangerous half of the design is the *refusals*, so most of these cases
exist to prove the engine declines to touch something it should not.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from scryvane.core import updater as up


def _git(*args, cwd=None):
    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "Scryvane Test", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "Scryvane Test", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1", "HOME": env.get("HOME", "/tmp"),
    })
    return subprocess.run(  # noqa: S603
        ["git", *args], cwd=cwd, env=env, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ).stdout.strip()


class RepoFixture:
    """A bare `origin` plus a working clone, both in a temp dir."""

    def __init__(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="scryvane-upd-"))
        self.bare = self.tmp / "origin.git"
        self.work = self.tmp / "work"
        _git("init", "--bare", "--initial-branch=main", str(self.bare))
        _git("init", "--initial-branch=main", str(self.work))
        _git("config", "user.email", "t@example.invalid", cwd=self.work)
        _git("config", "user.name", "Scryvane Test", cwd=self.work)
        (self.work / "version.txt").write_text("v1\n")
        _git("add", "-A", cwd=self.work)
        _git("commit", "-m", "v1", cwd=self.work)
        _git("remote", "add", "origin", str(self.bare), cwd=self.work)
        _git("push", "-u", "origin", "main", cwd=self.work)
        # a second clone acts as "upstream" so we can add commits properly
        self.upstream = self.tmp / "upstream"
        _git("clone", str(self.bare), str(self.upstream))
        _git("config", "user.email", "t@example.invalid", cwd=self.upstream)
        _git("config", "user.name", "Scryvane Test", cwd=self.upstream)

    def publish(self, text: str, message: str = "update") -> str:
        (self.upstream / "version.txt").write_text(text)
        _git("add", "-A", cwd=self.upstream)
        _git("commit", "-m", message, cwd=self.upstream)
        _git("push", "origin", "main", cwd=self.upstream)
        return _git("rev-parse", "HEAD", cwd=self.upstream)

    def target(self, kind: str = "self") -> up.Target:
        return up.Target(name="fixture", path=self.work, kind=kind)

    def cleanup(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


class UpdaterTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._allow = up.ALLOW_FILE_TRANSPORT
        up.ALLOW_FILE_TRANSPORT = True     # temp repos use file:// transport
        self.repo = RepoFixture()

    def tearDown(self) -> None:
        up.ALLOW_FILE_TRANSPORT = self._allow
        self.repo.cleanup()


class TestRemoteValidation(unittest.TestCase):
    def setUp(self) -> None:
        self._allow = up.ALLOW_FILE_TRANSPORT
        up.ALLOW_FILE_TRANSPORT = False

    def tearDown(self) -> None:
        up.ALLOW_FILE_TRANSPORT = self._allow

    def test_accepts_github_https(self):
        for url in ("https://github.com/owner/repo.git",
                    "https://github.com/owner/repo",
                    "git@github.com:owner/repo.git",
                    "ssh://git@github.com/owner/repo.git"):
            ok, why = up.validate_remote(url)
            self.assertTrue(ok, f"{url} rejected: {why}")

    def test_rejects_file_transport_by_default(self):
        ok, why = up.validate_remote("file:///etc")
        self.assertFalse(ok)
        self.assertIn("local transport", why)

    def test_rejects_other_hosts(self):
        for url in ("https://evil.example/owner/repo.git",
                    "https://github.com.evil.example/o/r.git"):
            ok, _ = up.validate_remote(url)
            self.assertFalse(ok, url)

    def test_rejects_shell_meta_and_weird_paths(self):
        for url in ("https://github.com/o/r;rm -rf /",
                    "https://github.com/o/-n",
                    "https://github.com/../../etc/passwd",
                    "https://github.com/\n r",
                    "",
                    "https://github.com/"):
            ok, _ = up.validate_remote(url)
            self.assertFalse(ok, repr(url))

    def test_oversized_url_rejected(self):
        ok, _ = up.validate_remote("https://github.com/o/" + "a" * 400)
        self.assertFalse(ok)

    def test_allowed_hosts_env_extends_list(self):
        os.environ["SCRYVANE_UPDATE_HOSTS"] = "github.com,gitlab.example"
        try:
            self.assertIn("gitlab.example", up.allowed_hosts())
            ok, _ = up.validate_remote("https://gitlab.example/o/r.git")
            self.assertTrue(ok)
        finally:
            os.environ.pop("SCRYVANE_UPDATE_HOSTS", None)


class TestInspect(UpdaterTestBase):
    def test_up_to_date(self):
        st = up.inspect(self.repo.target())
        self.assertEqual(st.state, "up-to-date")
        self.assertEqual(st.branch, "main")
        self.assertEqual(st.behind, 0)

    def test_behind_reports_distance(self):
        self.repo.publish("v2\n")
        self.repo.publish("v3\n")
        st = up.inspect(self.repo.target())
        self.assertEqual(st.state, "behind")
        self.assertEqual(st.behind, 2)

    def test_dirty_worktree_is_refused(self):
        (self.repo.work / "version.txt").write_text("local edit\n")
        st = up.inspect(self.repo.target())
        self.assertEqual(st.state, "dirty")

    def test_untracked_files_do_not_block(self):
        (self.repo.work / "scratch.log").write_text("noise\n")
        self.repo.publish("v2\n")
        st = up.inspect(self.repo.target())
        self.assertEqual(st.state, "behind")

    def test_diverged_history_is_refused(self):
        self.repo.publish("upstream\n")
        (self.repo.work / "version.txt").write_text("local commit\n")
        _git("commit", "-am", "local", cwd=self.repo.work)
        st = up.inspect(self.repo.target())
        self.assertEqual(st.state, "diverged")

    def test_not_a_repo(self):
        plain = Path(tempfile.mkdtemp(prefix="plainer-"))
        try:
            st = up.inspect(up.Target(name="x", path=plain))
            self.assertEqual(st.state, "not-a-repo")
        finally:
            shutil.rmtree(plain, ignore_errors=True)

    def test_missing_checkout(self):
        st = up.inspect(up.Target(name="x", path=Path("/nonexistent/scryvane-x")))
        self.assertEqual(st.state, "missing")

    def test_unsupported_remote_is_not_fetched(self):
        _git("remote", "set-url", "origin", "https://evil.example/o/r.git",
             cwd=self.repo.work)
        st = up.inspect(self.repo.target())
        self.assertEqual(st.state, "unsupported-remote")

    def test_no_remote(self):
        _git("remote", "remove", "origin", cwd=self.repo.work)
        st = up.inspect(self.repo.target())
        self.assertEqual(st.state, "no-remote")

    def test_network_false_is_local_only(self):
        self.repo.publish("v2\n")
        st = up.inspect(self.repo.target(), network=False)
        self.assertEqual(st.state, "unknown")   # never claims a distance unseen

    def test_state_is_json_serialisable(self):
        json.dumps(up.inspect(self.repo.target()).as_dict())


class TestApply(UpdaterTestBase):
    def setUp(self) -> None:
        super().setUp()
        up._LAST_APPLY = 0.0     # bypass the cool-down between apply() calls

    def test_fast_forward_moves_head(self):
        new_sha = self.repo.publish("v2\n")
        res = up.apply([self.repo.target(kind="self")])
        self.assertIn("fixture", res["updated"])
        self.assertTrue(res["restart_required"])
        self.assertEqual((self.repo.work / "version.txt").read_text(), "v2\n")
        self.assertEqual(up.head_sha(self.repo.work), new_sha)

    def test_module_update_does_not_ask_for_restart(self):
        self.repo.publish("v2\n")
        res = up.apply([self.repo.target(kind="module")])
        self.assertIn("fixture", res["updated"])
        self.assertFalse(res["restart_required"])

    def test_up_to_date_is_a_no_op(self):
        before = up.head_sha(self.repo.work)
        res = up.apply([self.repo.target()])
        self.assertEqual(res["updated"], [])
        self.assertEqual(up.head_sha(self.repo.work), before)

    def test_dirty_worktree_never_moves(self):
        self.repo.publish("v2\n")
        (self.repo.work / "version.txt").write_text("precious local work\n")
        before = up.head_sha(self.repo.work)
        res = up.apply([self.repo.target()])
        self.assertEqual(res["updated"], [])
        self.assertEqual(up.head_sha(self.repo.work), before)
        self.assertIn("precious local work",
                      (self.repo.work / "version.txt").read_text())

    def test_diverged_never_moves(self):
        self.repo.publish("upstream\n")
        (self.repo.work / "version.txt").write_text("local\n")
        _git("commit", "-am", "local", cwd=self.repo.work)
        before = up.head_sha(self.repo.work)
        up.apply([self.repo.target()])
        self.assertEqual(up.head_sha(self.repo.work), before)

    def test_merge_refuses_non_fast_forward_even_when_precheck_is_wrong(self):
        """Defence in depth: --ff-only must hold on its own.

        The pre-check (inspect) normally reports `diverged` and the merge is
        never reached, which makes it easy for the flag to be untested dead
        code. Here the pre-check is forced to lie — as it would if the branch
        moved between the check and the merge — and the merge itself must
        still refuse to rewrite history.
        """
        from unittest import mock

        # Upstream touches a *different* file, so a plain `git merge` would
        # succeed cleanly and create a merge commit — the conflict-free case is
        # the one where only --ff-only can protect the history.
        (self.repo.upstream / "other.txt").write_text("upstream side\n")
        _git("add", "-A", cwd=self.repo.upstream)
        _git("commit", "-m", "upstream adds a file", cwd=self.repo.upstream)
        _git("push", "origin", "main", cwd=self.repo.upstream)

        (self.repo.work / "version.txt").write_text("local work\n")
        _git("commit", "-am", "local commit", cwd=self.repo.work)
        before = up.head_sha(self.repo.work)
        self.assertFalse((self.repo.work / ".git" / "MERGE_HEAD").exists())

        real_inspect = up.inspect

        def lying_inspect(target, *, network=True):
            st = real_inspect(target, network=network)
            st.state, st.detail = "behind", "pretend the pre-check passed"
            return st

        with mock.patch.object(up, "inspect", lying_inspect):
            res = up.apply([self.repo.target()])

        self.assertEqual(up.head_sha(self.repo.work), before,
                         "merge rewrote history: --ff-only was not enforced")
        self.assertEqual(res["updated"], [])
        self.assertEqual(res["targets"][0]["state"], "error")
        # and the checkout must be usable afterwards, not stuck mid-merge
        self.assertFalse((self.repo.work / ".git" / "MERGE_HEAD").exists())
        self.assertEqual(up.dirty_files(self.repo.work), [])

    def test_cool_down_reports_busy(self):
        up._LAST_APPLY = __import__("time").time()
        res = up.apply([self.repo.target()])
        self.assertTrue(res.get("busy"))

    def test_concurrent_apply_is_single_flight(self):
        self.repo.publish("v2\n")
        results = []
        barrier = threading.Barrier(4)

        def worker():
            barrier.wait()
            results.append(up.apply([self.repo.target()]))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        busy = [r for r in results if r.get("busy")]
        self.assertEqual(len(busy), 3, "exactly one apply should win the lock")
        self.assertEqual(len([r for r in results if r.get("updated")]), 1)

    def test_git_call_is_bounded(self):
        # A timeout must surface as an error state, never hang the caller.
        rc, _, err = up._git(["rev-parse", "HEAD"], self.repo.work, timeout=0.001)
        self.assertIn(rc, (124, 0))
        if rc == 124:
            self.assertIn("timeout", err)


class TestMergeRecovery(UpdaterTestBase):
    def test_abort_clears_a_conflicted_merge(self):
        # Force a conflicting merge by hand, then prove the recovery path
        # leaves a clean, usable worktree.
        (self.repo.upstream / "version.txt").write_text("upstream side\n")
        _git("commit", "-am", "upstream", cwd=self.repo.upstream)
        _git("push", "origin", "main", cwd=self.repo.upstream)
        (self.repo.work / "version.txt").write_text("local side\n")
        _git("commit", "-am", "local", cwd=self.repo.work)
        _git("fetch", "origin", "main", cwd=self.repo.work)
        self.assertRaises(subprocess.CalledProcessError, _git, "merge", "FETCH_HEAD",
                          cwd=self.repo.work)
        self.assertTrue((self.repo.work / ".git" / "MERGE_HEAD").exists())

        self.assertTrue(up.abort_merge(self.repo.work))
        self.assertFalse((self.repo.work / ".git" / "MERGE_HEAD").exists())
        self.assertEqual(up.dirty_files(self.repo.work), [])
        self.assertEqual((self.repo.work / "version.txt").read_text(), "local side\n")

    def test_abort_is_a_no_op_without_a_merge(self):
        self.assertFalse(up.abort_merge(self.repo.work))


class TestAutoUpdater(unittest.TestCase):
    def test_env_disables_the_service(self):
        old = os.environ.get("SCRYVANE_AUTO_UPDATE")
        os.environ["SCRYVANE_AUTO_UPDATE"] = "0"
        try:
            svc = up.AutoUpdater(targets_factory=lambda: [])
            self.assertFalse(svc.enabled)
            self.assertIs(svc.start(), svc)
            self.assertIsNone(svc._thread)      # no thread when disabled
        finally:
            if old is None:
                os.environ.pop("SCRYVANE_AUTO_UPDATE", None)
            else:
                os.environ["SCRYVANE_AUTO_UPDATE"] = old

    def test_status_shape_is_stable(self):
        svc = up.AutoUpdater(interval=3600, watch=30, restart=False,
                             targets_factory=lambda: [])
        st = svc.status()
        for key in ("enabled", "running", "interval_s", "watch_s",
                    "auto_restart", "last_check", "last_result",
                    "restart_pending", "current_head"):
            self.assertIn(key, st)
        json.dumps(st)

    def test_run_once_on_empty_targets(self):
        up._LAST_APPLY = 0.0
        svc = up.AutoUpdater(interval=3600, watch=30, restart=False,
                             targets_factory=lambda: [])
        res = svc.run_once()
        self.assertFalse(res.get("restart_required"))
        self.assertEqual(svc.status()["last_result"], "up to date")

    def test_run_once_reports_targets(self):
        repo = RepoFixture()
        allow = up.ALLOW_FILE_TRANSPORT
        up.ALLOW_FILE_TRANSPORT = True
        up._LAST_APPLY = 0.0
        try:
            repo.publish("v2\n")
            svc = up.AutoUpdater(interval=3600, watch=30, restart=False,
                                 targets_factory=lambda: [repo.target("self")])
            res = svc.run_once()
            self.assertEqual(res["updated"], ["fixture"])
            self.assertEqual(svc.status()["last_result"], "updated fixture")
            self.assertTrue(svc.status()["restart_pending"])
            self.assertIn("updated", svc.status()["last_result"])
        finally:
            up.ALLOW_FILE_TRANSPORT = allow
            repo.cleanup()


class TestReconnectHook(UpdaterTestBase):
    def setUp(self) -> None:
        super().setUp()
        up._LAST_APPLY = 0.0

    def test_module_update_triggers_reconnect_callback(self):
        calls = []
        self.repo.publish("v2\n")
        svc = up.AutoUpdater(interval=3600, watch=30, restart=False,
                             targets_factory=lambda: [self.repo.target("module")],
                             on_modules_updated=lambda: calls.append(1))
        svc.run_once()
        self.assertEqual(calls, [1], "a module update must trigger a reconnect")
        self.assertIn("modules reconnected", svc.status()["last_result"])

    def test_self_update_does_not_reconnect_modules(self):
        calls = []
        self.repo.publish("v2\n")
        svc = up.AutoUpdater(interval=3600, watch=30, restart=False,
                             targets_factory=lambda: [self.repo.target("self")],
                             on_modules_updated=lambda: calls.append(1))
        svc.run_once()
        self.assertEqual(calls, [], "only module updates reconnect modules")
        self.assertTrue(svc.status()["restart_pending"])

    def test_failing_reconnect_is_recorded_not_raised(self):
        def boom():
            raise RuntimeError("adapter exploded")

        self.repo.publish("v2\n")
        svc = up.AutoUpdater(interval=3600, watch=30, restart=False,
                             targets_factory=lambda: [self.repo.target("module")],
                             on_modules_updated=boom)
        svc.run_once()                       # must not raise
        self.assertIn("reconnect failed", svc.status()["last_error"])


class TestCli(UpdaterTestBase):
    def test_json_flag_emits_json(self):
        import contextlib
        import io as _io

        buf = _io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = up.main(["--status", "--json"])
        self.assertEqual(rc, 0)
        json.loads(buf.getvalue())          # must be valid JSON, not prose

    def test_main_returns_zero_on_status(self):
        import contextlib
        import io as _io

        with contextlib.redirect_stdout(_io.StringIO()):
            rc = up.main(["--status"])
        self.assertEqual(rc, 0)

    def test_default_targets_include_self(self):
        names = [t.name for t in up.default_targets()]
        self.assertEqual(names[0], "scryvane")
        self.assertEqual(up.default_targets()[0].kind, "self")

    def test_status_of_is_json(self):
        payload = up.status_of([self.repo.target()])
        json.dumps(payload)
        self.assertIn("auto", payload)
        self.assertEqual(payload["self"]["kind"], "self")


class TestExecGuard(unittest.TestCase):
    def test_reexec_targets_the_server_module(self):
        # The restart path must rebuild argv from scratch — never re-run an
        # inherited, attacker-influenced command line.
        import inspect

        src = inspect.getsource(up._reexec)
        self.assertIn("scryvane.core.server", src)
        self.assertNotIn("sys.argv", src)


if __name__ == "__main__":
    unittest.main()
