"""Typed command parser for the console bar.

Design: no eval, no shell, no dynamic import — a fixed grammar mapping to
registry lookups. Unknown input returns a helpful error, never an
exception trace. The parser is pure (no I/O); the server supplies a
CommandContext with the side-effecting operations it permits.

Grammar
-------
  help [topic]
  status
  modules
  actions [module]
  run <module.action> [k=v ...]     e.g. run astracradle.help-topic keyword=boot
  tasks
  cancel <task-id>
  audit
  version
  clear                              (client-side only)
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable

from .security import SecurityError, validate_identifier, sanitize_text

_MAX_INPUT = 512


@dataclass
class CommandResult:
    ok: bool
    kind: str                 # "text" | "tasks" | "modules" | "actions" | "audit" | "telemetry"
    lines: list[str] = field(default_factory=list)
    data: Any = None
    suggest: list[str] = field(default_factory=list)


class CommandContext:
    """Side-effecting operations the parser is allowed to invoke."""

    def __init__(
        self,
        *,
        status: Callable[[], dict[str, Any]],
        modules: Callable[[], list[dict[str, Any]]],
        actions: Callable[..., list[dict[str, Any]]],
        run: Callable[str, dict[str, str], str],
        tasks: Callable[[], list[dict[str, Any]]],
        cancel: Callable[str, bool],
        audit: Callable[[], list[dict[str, Any]]],
    ) -> None:
        self.status = status
        self.modules = modules
        self.actions = actions
        self.run = run
        self.tasks = tasks
        self.cancel = cancel
        self.audit = audit


_KV_RE = re.compile(r"^([a-z][a-z0-9_-]{0,31})=(.*)$", re.DOTALL)

# Parser-level gate: argument values must never carry shell metacharacters
# or path traversal sequences. (The runner re-validates per-kind afterwards.)
_SHELLISH_RE = re.compile(r"[;&|`$<>]|\.\.")


def parse_and_run(raw: str, ctx: CommandContext) -> CommandResult:
    if not isinstance(raw, str):
        return CommandResult(False, "text", ["error: command must be text"])
    try:
        # F-11 (found by fuzzing): this sanitize call used to sit OUTSIDE the
        # rejection handler, so an over-long command escaped as a raw
        # SecurityError instead of a normal "rejected command" result — the
        # parser's contract is to always return a CommandResult.
        raw = sanitize_text(raw, max_chars=_MAX_INPUT, allow_newline=False)
    except SecurityError as exc:
        return CommandResult(False, "text", [f"error: {exc}"])
    if not raw:
        return CommandResult(False, "text", ["error: empty command"])

    try:
        parts = shlex.split(raw)
    except ValueError:
        return CommandResult(False, "text", ["error: unmatched quote"])
    if not parts:
        return CommandResult(False, "text", ["error: empty command"])

    verb, rest = parts[0].lower(), parts[1:]

    try:
        if verb in ("help", "?"):
            return _cmd_help(rest, ctx)
        if verb == "status":
            return _cmd_status(ctx)
        if verb in ("modules", "mods"):
            return _cmd_modules(ctx)
        if verb == "actions":
            return _cmd_actions(rest, ctx)
        if verb == "run":
            return _cmd_run(rest, ctx)
        if verb == "tasks":
            return _cmd_tasks(ctx)
        if verb == "cancel":
            return _cmd_cancel(rest, ctx)
        if verb == "audit":
            return _cmd_audit(ctx)
        if verb in ("version", "ver"):
            from . import __app_name__, __version__
            return CommandResult(True, "text", [f"{__app_name__} v{__version__}"])
        if verb == "clear":
            return CommandResult(True, "text", [])   # client interprets
        return CommandResult(
            False,
            "text",
            [f"error: unknown command '{verb}' — type 'help' for the list"],
        )
    except SecurityError as exc:
        return CommandResult(False, "text", [f"error: {exc}"])
    except Exception:
        # Never leak stack traces to the console.
        return CommandResult(False, "text", ["error: command failed"])


def _cmd_help(rest: list[str], ctx: CommandContext) -> CommandResult:
    lines = [
        "Scryvane command grammar:",
        "  help                      this list",
        "  status                    live CPU/RAM/load snapshot",
        "  modules                   registered modules & state",
        "  actions [module]          executable actions",
        "  run <mod.action> [k=v..]  execute an action (confirm-risk asks first)",
        "  tasks                     recent tasks",
        "  cancel <task-id>          stop a running task",
        "  audit                     recent security events",
        "  version                   hub version",
        "  clear                     clear console (client)",
    ]
    if rest:
        topic = rest[0].lower()
        if topic in ("run", "actions"):
            lines += ["", "Example: run astracradle.help-topic keyword=boot"]
        elif re.fullmatch(r"[a-z0-9 -]{1,32}", topic):
            lines.append(f"no detailed help for '{topic}'")
        else:
            # Never echo arbitrary/HTML-ish input back to the console.
            lines.append("no detailed help for that topic")
    return CommandResult(True, "text", lines)


def _cmd_status(ctx: CommandContext) -> CommandResult:
    snap = ctx.status()
    lines = [
        f"CPU {snap.get('cpu_pct', 0)}%  ·  RAM {snap.get('mem_pct', 0)}% "
        f"({snap.get('mem_used', 0) // (1 << 20)} / {snap.get('mem_total', 0) // (1 << 20)} MiB)",
        f"load {snap.get('load1', 0)} / {snap.get('load5', 0)} / {snap.get('load15', 0)}  ·  "
        f"uptime {snap.get('uptime_s', 0)}s",
    ]
    return CommandResult(True, "telemetry", lines, data=snap)


def _cmd_modules(ctx: CommandContext) -> CommandResult:
    mods = ctx.modules()
    lines = []
    for m in mods:
        state = "ON " if m.get("enabled") else "OFF"
        status = m.get("status", "")
        lines.append(f"[{state}] {m['id']:<12} {m.get('name', '')} ({status})")
    return CommandResult(True, "modules", lines or ["no modules registered"], data=mods)


def _cmd_actions(rest: list[str], ctx: CommandContext) -> CommandResult:
    module = None
    if rest:
        module = validate_identifier(rest[0].lower())
    acts = ctx.actions(module)
    lines = []
    for a in acts:
        marker = {"read": " ", "confirm": "?", "blocked": "x"}.get(a["risk"], " ")
        lines.append(f"{marker} {a['id']:<28} {a['label']}")
    if not lines:
        lines.append("no actions" + (f" for module '{module}'" if module else ""))
    return CommandResult(True, "actions", lines or ["no actions"], data=acts)


def _cmd_run(rest: list[str], ctx: CommandContext) -> CommandResult:
    if not rest:
        return CommandResult(
            False, "text", ["usage: run <module.action> [k=v ...]"]
        )
    action_id = rest[0].lower()
    args: dict[str, str] = {}
    for kv in rest[1:]:
        m = _KV_RE.match(kv)
        if not m:
            return CommandResult(False, "text", [f"error: bad argument '{kv[:40]}' (want k=v)"])
        value = m.group(2)
        if _SHELLISH_RE.search(value):
            return CommandResult(
                False, "text",
                [f"error: argument '{m.group(1)}' contains forbidden characters"],
            )
        args[m.group(1)] = value
    task_id = ctx.run(action_id, args)
    return CommandResult(
        True, "text", [f"queued {action_id} → task {task_id} (watch the task rail)"]
    )


def _cmd_tasks(ctx: CommandContext) -> CommandResult:
    tasks = ctx.tasks()
    if not tasks:
        return CommandResult(True, "text", ["no tasks yet"])
    lines = []
    for t in tasks[:10]:
        lines.append(
            f"{t['id']}  {t['status']:<8} {t['action_id']:<28} {t.get('error', '')}"
        )
    return CommandResult(True, "tasks", lines, data=tasks)


def _cmd_cancel(rest: list[str], ctx: CommandContext) -> CommandResult:
    if not rest:
        return CommandResult(False, "text", ["usage: cancel <task-id>"])
    tid = rest[0].lower()
    ok = ctx.cancel(tid)
    if ok:
        return CommandResult(True, "text", [f"cancellation requested for {tid}"])
    return CommandResult(False, "text", [f"task {tid} not running or unknown"])


def _cmd_audit(ctx: CommandContext) -> CommandResult:
    events = ctx.audit()
    if not events:
        return CommandResult(True, "text", ["audit log empty"])
    lines = []
    for e in events[-15:]:
        lines.append(f"{e['kind']:<18} {e['detail']}")
    return CommandResult(True, "audit", lines, data=events)
