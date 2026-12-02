"""Hardened subprocess runner for module actions.

Security invariants (verified by the attack suite):
  * shell=False always — actions are argv lists, never strings.
  * argv[0] is a python interpreter; middle tokens are validated against
    the registry template BEFORE placeholder substitution; substituted
    values are re-validated per kind (keyword/identifier) and re-scanned
    for shell metacharacters as defense in depth.
  * Minimal environment: PATH/HOME/LANG/LC_ALL/TERM=dumb only — no
    credential-bearing variables leak to child processes.
  * Fixed cwd (project dir) — no attacker-controlled working directory.
  * start_new_session=True so timeouts can SIGKILL the whole group.
  * Output hard-capped (bytes) with an explicit truncation marker.
  * Concurrency semaphore (default 2) so the hub can never be turned
    into a fork bomb; per-action cooldown prevents hammering.

Resource philosophy: nothing runs persistently. Every module action is
spawn-capture-exit, so idle cost of the hub is one small Python process.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .registry import REGISTRY, Action
from .security import (
    SecurityError,
    validate_identifier,
    validate_keyword,
    validate_argv_token,
)

MAX_OUTPUT_BYTES = 256 * 1024      # per stream
MAX_TASK_HISTORY = 100
DEFAULT_CONCURRENCY = 2
ACTION_COOLDOWN_S = 1.5
TRUNCATION_MARKER = "\n… [output truncated by Scryvane] …\n"

_SHELL_META_RE = re.compile(r"[;&|`$<>\\\n\r]|(\$\()|(\$\{)")


def _strip_ansi(text: str) -> str:
    return re.sub(
        r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)", "", text
    )


def _sanitize_output(raw: bytes) -> str:
    """Decode, strip ANSI escapes + control chars, cap length."""
    text = raw.decode("utf-8", errors="replace")
    text = _strip_ansi(text)
    # Keep \n and \t; drop other C0 controls (and any stray CR).
    text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f]", lambda m: "" if m.group() not in "\n\t" else m.group(), text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > MAX_OUTPUT_BYTES:
        text = text[:MAX_OUTPUT_BYTES] + TRUNCATION_MARKER
    return text


def _minimal_env(pythonpath: tuple[str, ...] = ()) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
        "TERM": "dumb",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if pythonpath:
        # Only paths that exist on disk; joined for the child interpreter.
        entries = [p for p in pythonpath if p and os.path.isdir(p)]
        if entries:
            env["PYTHONPATH"] = os.pathsep.join(entries)
    return env


def _no_shell_meta(value: str) -> bool:
    return _SHELL_META_RE.search(value) is None


@dataclass
class TaskRecord:
    id: str
    action_id: str
    label: str
    argv_display: str
    started_at: float
    finished_at: float | None = None
    exit_code: int | None = None
    status: str = "running"          # running | done | failed | timeout | killed | rejected
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    error: str = ""
    pid: int | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def public(self, include_output: bool = True) -> dict[str, Any]:
        out = {
            "id": self.id,
            "action_id": self.action_id,
            "label": self.label,
            "argv": self.argv_display,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_code": self.exit_code,
            "status": self.status,
            "error": self.error,
            "pid": self.pid,
            "meta": self.meta,
        }
        if include_output:
            out["stdout"] = self.stdout
            out["stderr"] = self.stderr
            out["truncated"] = self.truncated
        return out


class TaskRunner:
    def __init__(self, project_dir: str) -> None:
        self.project_dir = project_dir
        self._lock = threading.Lock()
        self._sem = threading.Semaphore(DEFAULT_CONCURRENCY)
        self._tasks: dict[str, TaskRecord] = {}
        # S1: NOT maxlen-bounded — a maxlen deque evicts silently and the
        # caller never learns which id left, so the pruning loop below could
        # never fire and _tasks grew without bound. Prune explicitly instead.
        self._order: deque[str] = deque()
        self._cooldowns: dict[str, float] = {}
        self._pending: dict[str, threading.Event] = {}  # task_id -> kill event

    # -- introspection ----------------------------------------------------
    def list_tasks(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                self._tasks[tid].public(include_output=False)
                for tid in reversed(self._order)
                if tid in self._tasks
            ]

    def get_task(self, task_id: str) -> TaskRecord:
        validate_identifier(task_id, max_chars=40)
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                raise SecurityError("unknown task", 404)
            return task

    def running_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.status == "running")

    def is_cooling(self, action_id: str) -> bool:
        """True while this action's anti-hammer cooldown is active.

        Used by the execute path to REJECT BEFORE consuming a single-use
        confirmation — a cooling action must not burn the user's confirm.
        """
        with self._lock:
            last = self._cooldowns.get(action_id, 0.0)
            return (time.time() - last) < ACTION_COOLDOWN_S

    # -- cancellation -----------------------------------------------------
    def cancel(self, task_id: str) -> bool:
        task = self.get_task(task_id)
        with self._lock:
            ev = self._pending.get(task_id)
        if ev is None:
            return False  # already finished
        ev.set()
        return True

    # -- execution --------------------------------------------------------
    def shutdown(self) -> int:
        """Kill every child still running, by process group.

        Without this a restart (or a SIGTERM from a supervisor) orphans the
        children of in-flight tasks: they keep the CPU, keep file locks, and
        the next server has no handle on them. Returns how many were killed.
        """
        killed = 0
        with self._lock:
            tasks = list(self._tasks.values())
        for task in tasks:
            if task.status != "running":
                continue
            try:
                if task.pid:
                    os.killpg(task.pid, signal.SIGKILL)
                    killed += 1
            except (ProcessLookupError, PermissionError, OSError):
                continue
            task.status = "killed"
        return killed

    def _interpreter(self, act: Action) -> str:
        """Which python runs this action.

        Modules may ship their own environment (TraceGlass is a Typer/FastAPI
        app with third-party deps), so an action can name an interpreter. That
        is a code-execution choice made by module *data*, so it is locked down:
        the file must exist, be executable, live inside the module's own
        checkout, and be a python. Anything else silently falls back to
        Scryvane's interpreter rather than running an arbitrary binary.

        Containment is checked on the *logical* path, not its realpath, because
        a virtualenv's ``bin/python`` is normally a symlink to the system
        interpreter — resolving it would land outside the checkout and reject
        every venv. The symlink target is validated separately, so a symlink
        called ``python`` that points at ``/bin/sh`` is still refused.
        """
        import sys

        if not act.python:
            return sys.executable
        candidate = os.path.normpath(act.python)
        if not os.path.isabs(candidate):
            return sys.executable
        if not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
            return sys.executable
        if not os.path.basename(candidate).startswith("python"):
            return sys.executable
        # A symlink is fine only if it also resolves to something python-ish.
        if not os.path.basename(os.path.realpath(candidate)).startswith("python"):
            return sys.executable
        roots = [os.path.normpath(p) for p in act.pythonpath if os.path.isdir(p)]
        if not any(candidate.startswith(root + os.sep) for root in roots):
            return sys.executable
        return candidate

    def _build_argv(self, act: Action, args: dict[str, str]) -> list[str]:
        """Assemble argv from the registry template + validated args."""
        argv: list[str] = [self._interpreter(act)]
        for token in act.argv:
            if token.startswith("{args.") and token.endswith("}"):
                name = token[len("{args."):-1]
                kind = next((k for n, k, _ in act.args if n == name), None)
                if kind is None:
                    raise SecurityError("action arg not declared")
                value = args.get(name)
                if value is None or value == "":
                    raise SecurityError(f"missing argument: {name}")
                if kind == "keyword":
                    value = validate_keyword(value)
                elif kind == "identifier":
                    value = validate_identifier(value)
                else:
                    raise SecurityError("unknown arg kind")
                # Defense in depth: substituted values must be shell-meta free.
                if not _no_shell_meta(value):
                    raise SecurityError("argument contains shell metacharacters")
                argv.append(value)
            else:
                # Static template token — must itself look like a safe flag/literal.
                if token.startswith("-"):
                    argv.append(validate_argv_token(token))
                else:
                    # Literal (e.g. "-m", "astracradle"): conservative charset.
                    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", token):
                        raise SecurityError("illegal template token")
                    argv.append(token)
        # Final sweep over the assembled argv.
        for tok in argv[1:]:
            if not _no_shell_meta(tok):
                raise SecurityError("assembled argv contains shell metacharacters")
        return argv

    def submit(
        self,
        action_id: str,
        args: dict[str, str] | None = None,
        source: str = "ui",
        cooldown: bool = True,
    ) -> TaskRecord:
        args = args or {}
        act = REGISTRY.get(action_id)   # validates ids + module enabled/available
        if act.risk == "blocked":
            raise SecurityError("action is blocked by policy", 403)

        # Build + validate argv BEFORE touching cooldown state: a rejected
        # submission must have no side effects (no cooldown pollution).
        argv = self._build_argv(act, args)

        # Per-action cooldown (anti-hammering / resource guard). Feed polls
        # bypass it — their own interval is the throttle, and they must never
        # starve an operator's click (or vice versa).
        now = time.time()
        if cooldown:
            with self._lock:
                last = self._cooldowns.get(act.full_id, 0.0)
                if now - last < ACTION_COOLDOWN_S:
                    raise SecurityError("action cooling down — retry shortly", 429)
                self._cooldowns[act.full_id] = now
        task = TaskRecord(
            id=uuid.uuid4().hex[:12],
            action_id=act.full_id,
            label=act.label,
            argv_display=" ".join(_display_token(t) for t in argv),
            started_at=now,
            meta={"source": source, "risk": act.risk, "network": act.network},
        )
        with self._lock:
            self._tasks[task.id] = task
            self._order.append(task.id)
            # History bound.
            while len(self._order) > MAX_TASK_HISTORY:
                old = self._order.popleft()
                self._tasks.pop(old, None)

        thread = threading.Thread(
            target=self._execute,
            args=(task, argv, act),
            name=f"scryvane-task-{task.id}",
            daemon=True,
        )
        thread.start()
        return task

    def _execute(self, task: TaskRecord, argv: list[str], act: Action) -> None:
        acquired = self._sem.acquire(timeout=5.0)
        if not acquired:
            task.status = "rejected"
            task.error = "concurrency limit reached"
            task.finished_at = time.time()
            return

        kill_event = threading.Event()
        with self._lock:
            self._pending[task.id] = kill_event

        try:
            proc = subprocess.Popen(  # noqa: S603 — argv list, shell=False enforced
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                cwd=self.project_dir,
                env=_minimal_env(act.pythonpath),
                shell=False,
                start_new_session=True,
                text=False,
            )
            task.pid = proc.pid

            def _watch_kill() -> None:
                if kill_event.wait(timeout=act.timeout_s):
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass

            watcher = threading.Thread(target=_watch_kill, daemon=True)
            watcher.start()

            try:
                out_b, err_b = proc.communicate(timeout=act.timeout_s + 5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                out_b, err_b = proc.communicate(timeout=5)
                task.status = "timeout"
                task.error = f"timed out after {act.timeout_s}s"
            else:
                if kill_event.is_set():
                    task.status = "killed"
                    task.error = "cancelled by user"
                else:
                    task.exit_code = proc.returncode
                    task.status = "done" if proc.returncode == 0 else "failed"
                    if proc.returncode != 0:
                        task.error = f"exit code {proc.returncode}"

            stdout = _sanitize_output(out_b or b"")
            stderr = _sanitize_output(err_b or b"")
            task.stdout = stdout
            task.stderr = stderr
            if len(stdout) >= MAX_OUTPUT_BYTES or len(stderr) >= MAX_OUTPUT_BYTES:
                task.truncated = True
        except FileNotFoundError:
            task.status = "failed"
            task.error = "executable not found"
        except Exception as exc:  # never let a runner crash the server
            task.status = "failed"
            task.error = f"runner error: {type(exc).__name__}"
        finally:
            task.finished_at = time.time()
            with self._lock:
                self._pending.pop(task.id, None)
            self._sem.release()

    # -- waiting helper (tests / CLI) -------------------------------------
    def wait(self, task_id: str, timeout: float = 130.0) -> TaskRecord:
        deadline = time.time() + timeout
        while time.time() < deadline:
            task = self.get_task(task_id)
            if task.status != "running":
                return task
            time.sleep(0.1)
        return self.get_task(task_id)


def _display_token(tok: str) -> str:
    if _SHELL_META_RE.search(tok) or " " in tok:
        return "'" + tok.replace("'", "'\\''") + "'"
    return tok
