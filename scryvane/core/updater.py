"""Fully automatic update engine: pull Scryvane, pull its modules, restart.

Design rules (this code runs `git` and then *executes the new code*, so the
trust boundary is explicit):

* **Fast-forward only.** No `merge` strategies, no rebase, no `reset --hard`,
  no `--force`, ever. If local history diverged from upstream the target is
  reported as `diverged` and left untouched.
* **Clean tree only.** A checkout with modified tracked files is never touched
  (`dirty`), so an update can never eat uncommitted work.
* **Allowlisted remotes.** `origin` must be https/git@ on a host in
  `SCRYVANE_UPDATE_HOSTS` (default `github.com`). Anything else (a `file://`
  URL that could point at `/etc`, an unvetted mirror) is `unsupported-remote`
  and is never fetched.
* **No hooks, no prompts, no stray transports.** Every git call runs with
  `core.hooksPath=/dev/null`, `protocol.file.allow=never`,
  `GIT_TERMINAL_PROMPT=0`, `shell=False`, a hard timeout and bounded output.
* **Single flight.** Only one update run at a time; concurrent requests return
  the in-flight state instead of racing on the same worktree.
* **Restart only when Scryvane itself changed.** Module checkouts are read
  fresh by subprocesses on each run, so they need no restart; new Scryvane code
  does, and the watcher notices the new HEAD within
  `SCRYVANE_UPDATE_WATCH` seconds and re-execs the server in place.

Environment:

    SCRYVANE_AUTO_UPDATE=0        disable the background updater entirely
    SCRYVANE_UPDATE_INTERVAL=21600  seconds between network checks (default 6h)
    SCRYVANE_UPDATE_WATCH=30      seconds between local HEAD checks
    SCRYVANE_UPDATE_RESTART=0     pull automatically, but never auto-restart
    SCRYVANE_UPDATE_HOSTS=github.com,gitlab.com
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

DEFAULT_INTERVAL = 6 * 3600
DEFAULT_WATCH = 30
MIN_INTERVAL = 60
_GIT_TIMEOUT = 120
_MAX_OUTPUT = 65536

#: hosts we are willing to pull code from
def allowed_hosts() -> tuple[str, ...]:
    raw = os.environ.get("SCRYVANE_UPDATE_HOSTS", "github.com")
    return tuple(h.strip().lower() for h in raw.split(",") if h.strip())


#: tests flip this to allow local bare repos (file:// transport)
ALLOW_FILE_TRANSPORT = False

_REMOTE_RE = re.compile(
    r"""^(?:
        https?://(?P<host1>[A-Za-z0-9.\-]+)(?::\d+)?/(?P<path1>[^\s]+)
      | ssh://git@(?P<host2>[A-Za-z0-9.\-]+)(?::\d+)?/(?P<path2>[^\s]+)
      | git@(?P<host3>[A-Za-z0-9.\-]+):(?P<path3>[^\s]+)
      | file://(?P<path4>/[^\s]+)
      | (?P<path5>/[^\s]+)
    )$""",
    re.VERBOSE,
)


class UpdateError(Exception):
    """A refusal or a failure that should be surfaced, never swallowed."""


@dataclass
class Target:
    """One checkout the engine may update."""

    name: str                     # "scryvane" | "astracradle" | "traceglass"
    path: Path
    kind: str = "module"          # "self" | "module"
    restart_needed: bool = False  # only "self" always needs a restart

    def exists(self) -> bool:
        return self.path.is_dir()


@dataclass
class TargetState:
    name: str
    kind: str
    path: str
    state: str = "unknown"      # see STATES below
    branch: str = ""
    local: str = ""
    remote: str = ""
    behind: int = 0
    detail: str = ""
    checked_at: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "kind": self.kind, "path": self.path,
            "state": self.state, "branch": self.branch,
            "local": self.local[:12], "remote": self.remote[:12],
            "behind": self.behind, "detail": self.detail,
            "checked_at": round(self.checked_at, 3),
        }


# states: up-to-date | behind | updated | dirty | diverged | no-remote |
#         unsupported-remote | not-a-repo | auth-required | error | missing

def _git_bin() -> str:
    return os.environ.get("SCRYVANE_GIT", "git")


def _git(args: list[str], cwd: Path, *, timeout: int = _GIT_TIMEOUT,
         extra: list[str] | None = None) -> tuple[int, str, str]:
    """Run git safely. Returns (rc, stdout, stderr); never raises for rc != 0."""
    argv = [
        _git_bin(),
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "advice.detachedHead=false",
        "-c", f"protocol.file.allow={'always' if ALLOW_FILE_TRANSPORT else 'never'}",
    ]
    argv += (extra or [])
    argv += args
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",      # never block waiting for a password
        "GIT_ASKPASS": "/bin/true",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ADVICE": "0",
    }
    # Credentials, when the operator wants private checkouts, come from a file
    # the operator controls — never from Scryvane's own config.
    for keep in ("GITHUB_TOKEN", "GH_TOKEN", "GIT_SSH_COMMAND"):
        if keep in os.environ:
            env[keep] = os.environ[keep]
    try:
        proc = subprocess.run(  # noqa: S603 — fixed argv, shell=False
            argv, cwd=str(cwd), env=env, shell=False, timeout=timeout,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"git timeout after {timeout}s"
    except FileNotFoundError:
        return 127, "", "git not installed"
    out = proc.stdout.decode("utf-8", "replace")[:_MAX_OUTPUT]
    err = proc.stderr.decode("utf-8", "replace")[:_MAX_OUTPUT]
    return proc.returncode, out.strip(), err.strip()


def validate_remote(url: str) -> tuple[bool, str]:
    """True when `url` is a remote we are willing to pull from."""
    if not url or len(url) > 300:
        return False, "empty or oversized remote url"
    if any(c in url for c in "\n\r\t\x00"):
        return False, "control characters in remote url"
    m = _REMOTE_RE.match(url)
    if not m:
        return False, "unrecognised remote url"
    local = m.group("path4") or m.group("path5")
    if local:
        # Local transports are refused unless explicitly enabled (tests); a
        # remote that resolves to a filesystem path is arbitrary-disk-read.
        if not ALLOW_FILE_TRANSPORT:
            return False, "local transport is disabled"
        if not local.startswith("/") or ".." in local:
            return False, "suspicious local path"
        return True, ""
    host = (m.group("host1") or m.group("host2") or m.group("host3") or "").lower()
    path = m.group("path1") or m.group("path2") or m.group("path3") or ""
    if not host or host not in allowed_hosts():
        return False, f"host '{host}' is not in SCRYVANE_UPDATE_HOSTS"
    segments = [seg for seg in path.strip("/").split("/") if seg]
    if len(segments) < 2 or any(
            seg.startswith("-") or seg in (".", "..") or ".." in seg
            for seg in segments):
        return False, "unexpected repository path"
    return True, ""


def _short(sha: str) -> str:
    return sha.strip()[:12]


def head_sha(path: Path) -> str:
    """Cheap local HEAD read — no network, safe to call in a tight loop."""
    rc, out, _ = _git(["rev-parse", "HEAD"], path, timeout=15)
    return out if rc == 0 else ""


def branch_of(path: Path) -> str:
    rc, out, _ = _git(["rev-parse", "--abbrev-ref", "HEAD"], path, timeout=15)
    return out if rc == 0 else ""


def is_checkout(path: Path) -> bool:
    return (path / ".git").exists()


def remote_url(path: Path) -> str:
    rc, out, _ = _git(["config", "--get", "remote.origin.url"], path, timeout=15)
    return out if rc == 0 else ""


def abort_merge(path: Path) -> bool:
    """Undo a merge that failed partway (conflict, hook, index lock).

    A fast-forward-only update should never conflict, but "should never"
    is exactly the assumption worth defending: if a merge is somehow in
    progress after a failure, abort it so the checkout is not left with
    unmerged paths that block every later update.
    """
    if not (path / ".git" / "MERGE_HEAD").exists():
        return False
    rc, _, _ = _git(["merge", "--abort"], path, timeout=60)
    return rc == 0


def dirty_files(path: Path) -> list[str]:
    """Tracked-file changes only — untracked junk (logs, caches) is fine."""
    rc, out, _ = _git(["status", "--porcelain", "--untracked-files=no"], path,
                      timeout=30)
    if rc != 0:
        return ["<status failed>"]
    return [ln for ln in out.splitlines() if ln.strip()]


def inspect(target: Target, *, network: bool = True) -> TargetState:
    """Describe one checkout without changing anything."""
    st = TargetState(name=target.name, kind=target.kind, path=str(target.path),
                     checked_at=time.time())
    if not target.exists():
        st.state, st.detail = "missing", "checkout not present"
        return st
    if not is_checkout(target.path):
        st.state, st.detail = "not-a-repo", "no .git directory"
        return st

    st.local = _short(head_sha(target.path))
    st.branch = branch_of(target.path)
    if not st.branch or st.branch == "HEAD":
        st.state, st.detail = "diverged", "detached HEAD — refusing to update"
        return st

    url = remote_url(target.path)
    ok, why = validate_remote(url)
    if not url:
        st.state, st.detail = "no-remote", "no origin remote configured"
        return st
    if not ok:
        st.state, st.detail = "unsupported-remote", why
        return st

    if dirty_files(target.path):
        st.state, st.detail = "dirty", "uncommitted changes to tracked files"
        return st

    if not network:
        st.state = "unknown"
        st.detail = "local checks only"
        return st

    rc, out, err = _git(["ls-remote", "origin", f"refs/heads/{st.branch}"],
                        target.path, timeout=60)
    if rc != 0:
        low = (err + out).lower()
        if "authentication" in low or "could not read username" in low \
                or "403" in low or "permission" in low:
            st.state, st.detail = "auth-required", "remote needs credentials"
        else:
            st.state, st.detail = "error", err[:200] or "ls-remote failed"
        return st
    remote_sha = ""
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 1:
            remote_sha = parts[0]
            break
    st.remote = _short(remote_sha)
    if not remote_sha:
        st.state, st.detail = "error", "remote branch not found"
        return st
    if remote_sha == head_sha(target.path):
        st.state = "up-to-date"
        return st

    # is the local HEAD an ancestor of the remote (fast-forwardable)?
    rc, out, _ = _git(["fetch", "--quiet", "--no-tags", "origin", st.branch],
                      target.path, timeout=120)
    if rc != 0:
        st.state, st.detail = "error", "fetch failed"
        return st
    rc, out, _ = _git(["rev-list", "--count", f"HEAD..FETCH_HEAD"], target.path,
                      timeout=60)
    behind = int(out or 0) if rc == 0 and out.isdigit() else 0
    rc2, out2, _ = _git(["rev-list", "--count", f"FETCH_HEAD..HEAD"], target.path,
                        timeout=60)
    ahead = int(out2 or 0) if rc2 == 0 and out2.isdigit() else 0
    st.behind = behind
    if ahead:
        st.state = "diverged"
        st.detail = f"local commits not on the remote ({ahead} ahead)"
    else:
        st.state = "behind"
        st.detail = f"{behind} commit(s) available"
    return st


_LOCK = threading.Lock()
_LAST_APPLY = 0.0
MIN_APPLY_GAP = 5.0      # seconds; blunts hammering

def apply(targets: list[Target], *, network: bool = True) -> dict[str, Any]:
    """Fast-forward every target that is clean and behind. Never forces."""
    global _LAST_APPLY
    if not targets:
        return {"busy": False, "updated": [], "restart_required": False,
                "targets": [], "applied_at": _LAST_APPLY, "detail": "no targets"}
    if not _LOCK.acquire(blocking=False):
        return {"busy": True, "targets": [], "detail": "an update is in flight"}
    try:
        if time.time() - _LAST_APPLY < MIN_APPLY_GAP:
            return {"busy": True, "targets": [],
                    "detail": "cooling down — try again in a moment"}
        results: list[TargetState] = []
        restart = False
        for target in targets:
            st = inspect(target, network=network)
            if st.state != "behind":
                results.append(st)
                continue
            before = head_sha(target.path)
            rc, out, err = _git(["merge", "--ff-only", "--quiet", "FETCH_HEAD"],
                                target.path, timeout=120)
            if rc != 0:
                aborted = abort_merge(target.path)
                recovery = "merge aborted, tree restored" if aborted else "no merge to abort"
                st.state = "error"
                st.detail = ((err or out or "merge --ff-only failed")[:160]
                             + f" [{recovery}]")
                results.append(st)
                continue
            after = head_sha(target.path)
            st.local, st.state = _short(after), "updated"
            st.detail = f"{_short(before)} → {_short(after)}"
            st.behind = 0
            if target.kind == "self":
                restart = True
            results.append(st)
        _LAST_APPLY = time.time()
        return {
            "busy": False,
            "updated": [r.name for r in results if r.state == "updated"],
            "restart_required": restart,
            "targets": [r.as_dict() for r in results],
            "applied_at": _LAST_APPLY,
            "detail": "",
        }
    finally:
        _LOCK.release()


def default_targets() -> list[Target]:
    """Scryvane itself plus every module checkout that is present."""
    from .module_path import SPECS

    out = [Target(name="scryvane", path=ROOT, kind="self")]
    for spec in SPECS:
        found = spec.find()
        if found:
            out.append(Target(name=spec.module_id, path=Path(found), kind="module"))
    return out


def status_of(targets: list[Target] | None = None) -> dict[str, Any]:
    targets = targets if targets is not None else default_targets()
    states = [inspect(t, network=False).as_dict() for t in targets]
    return {
        "auto": get_updater().status(),
        "targets": states,
        "self": next((s for s in states if s["kind"] == "self"), None),
    }


# --------------------------------------------------------------------------
# background service
# --------------------------------------------------------------------------
class AutoUpdater:
    """Pulls at `interval`, watches HEAD at `watch` so new code goes live."""

    def __init__(self, *, interval: float | None = None,
                 watch: float | None = None,
                 restart: bool | None = None,
                 targets_factory=default_targets,
                 on_modules_updated=None) -> None:
        self.interval = float(interval if interval is not None
                              else os.environ.get("SCRYVANE_UPDATE_INTERVAL",
                                                  DEFAULT_INTERVAL))
        self.watch = float(watch if watch is not None
                           else os.environ.get("SCRYVANE_UPDATE_WATCH",
                                               DEFAULT_WATCH))
        self.restart = (os.environ.get("SCRYVANE_UPDATE_RESTART", "1") != "0"
                        if restart is None else restart)
        self.enabled = os.environ.get("SCRYVANE_AUTO_UPDATE", "1") != "0"
        self._targets_factory = targets_factory
        # Called with the update result when a *module* checkout changed: the
        # server re-registers module adapters so they reconnect in place.
        self._on_modules_updated = on_modules_updated
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._state: dict[str, Any] = {
            "enabled": self.enabled, "running": False,
            "interval_s": self.interval, "watch_s": self.watch,
            "auto_restart": self.restart,
            "last_check": 0.0, "last_apply": 0.0,
            "last_result": "", "restart_pending": False,
            "booted_at": time.time(), "last_error": "",
            "targets": [],
        }
        self._seen_head = ""

    # -- lifecycle -------------------------------------------------------
    def start(self) -> "AutoUpdater":
        if not self.enabled or self._thread:
            return self
        self._seen_head = head_sha(ROOT)
        self._thread = threading.Thread(target=self._loop, name="scryvane-updater",
                                        daemon=True)
        self._thread.start()
        self._state["running"] = True
        return self

    def stop(self) -> None:
        self._stop.set()

    # -- state -----------------------------------------------------------
    def status(self) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._state)
        snap["current_head"] = head_sha(ROOT)[:12]
        return snap

    def _record(self, **kw: Any) -> None:
        with self._lock:
            self._state.update(kw)

    # -- work ------------------------------------------------------------
    def run_once(self, *, apply_changes: bool = True) -> dict[str, Any]:
        """Check every target; fast-forward the ones that are behind."""
        self._record(last_check=time.time(), last_error="")
        try:
            targets = self._targets_factory()
            if not apply_changes:
                res = {"targets": [inspect(t).as_dict() for t in targets],
                       "restart_required": False, "busy": False}
            else:
                res = apply(targets)
            states = res.get("targets") or []
            self._record(targets=states)
            if res.get("busy"):
                # Never report a skipped run as "up to date" — that would hide
                # a real update behind a cool-down.
                self._record(last_result="busy — update already in flight")
                return res
            if res.get("updated"):
                self._record(last_apply=res["applied_at"],
                             last_result="updated " + ", ".join(res["updated"]),
                             restart_pending=bool(res.get("restart_required")))
                modules_changed = [
                    st["name"] for st in states
                    if st.get("state") == "updated" and st.get("kind") == "module"
                ]
                if modules_changed and self._on_modules_updated:
                    try:
                        self._on_modules_updated()
                        self._record(last_result=(
                            "updated " + ", ".join(res["updated"])
                            + " · modules reconnected"))
                    except Exception as exc:      # pragma: no cover — defensive
                        self._record(last_error=(
                            f"module reconnect failed: {type(exc).__name__}"))
            else:
                self._record(last_result="up to date")
            return res
        except Exception as exc:  # pragma: no cover — defensive
            self._record(last_error=f"{type(exc).__name__}: {exc}")
            return {"error": str(exc), "targets": []}

    def _loop(self) -> None:
        next_net = time.time() + min(120.0, self.interval)  # let boot settle
        while not self._stop.is_set():
            now = time.time()
            if now >= next_net:
                try:
                    self.run_once()
                except Exception:  # pragma: no cover
                    pass
                next_net = time.time() + self.interval
            head = head_sha(ROOT)
            if head and self._seen_head and head != self._seen_head:
                new, old = head, self._seen_head
                self._seen_head = head
                self._record(restart_pending=False, last_result=(
                    f"new code {_short(old)} → {_short(new)}"))
                if self.restart:
                    _reexec()
            self._stop.wait(self.watch)


def _reexec() -> None:
    """Replace this process with a fresh server, same PID, same argv."""
    argv = [sys.executable, "-m", "scryvane.core.server"]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:  # pragma: no cover
        pass
    try:
        os.execve(sys.executable, argv, env)   # noqa: S606 — fixed argv
    except Exception:  # pragma: no cover — exec failed: keep running
        pass


_AUTO: AutoUpdater | None = None
_AUTO_LOCK = threading.Lock()


def get_updater() -> AutoUpdater:
    """Process-wide updater (created on first use, not started)."""
    global _AUTO
    with _AUTO_LOCK:
        if _AUTO is None:
            _AUTO = AutoUpdater()
        return _AUTO


def start_updater(on_modules_updated=None) -> AutoUpdater:
    svc = get_updater()
    if on_modules_updated is not None:
        svc._on_modules_updated = on_modules_updated  # noqa: SLF001
    return svc.start()


# --------------------------------------------------------------------------
# CLI: python3 -m scryvane.core.updater --status|--check|--apply
# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    want_status = "--status" in args or not args
    want_check = "--check" in args
    want_apply = "--apply" in args

    targets = default_targets()
    if want_apply:
        res = apply(targets)
        payload = res
        rc = 0 if not res.get("error") else 1
        if res.get("updated"):
            rc = 0
    elif want_check:
        states = [inspect(t).as_dict() for t in targets]
        payload = {"targets": states,
                   "behind": [s["name"] for s in states if s["state"] == "behind"]}
        rc = 0
    else:
        payload = status_of(targets)
        rc = 0

    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for st in payload.get("targets") or []:
            print(f"{st['name']:<12} {st['state']:<20} "
                  f"{st.get('local') or '-':<12} {st.get('remote') or '':<12} "
                  f"{st.get('detail', '')}")
        if payload.get("updated"):
            print("updated:", ", ".join(payload["updated"]))
        if payload.get("restart_required"):
            print("restart required: yes (the server reloads itself)")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
