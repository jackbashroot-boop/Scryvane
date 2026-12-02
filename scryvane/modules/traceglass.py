"""Traceglass module adapter — manifest-driven.

Traceglass is an external program with its own CLI that will keep evolving.
Hardcoding its flags into Scryvane would mean a Scryvane release every time
Traceglass gains a verb, so the adapter reads a **manifest** the checkout
publishes and turns it into registry actions:

    <checkout>/scryvane.module.json
    {
      "name": "Traceglass",
      "version": "1.0.0",
      "description": "...",
      "actions": [
        {"id": "find", "label": "Find anything",
         "description": "Query people, places, items.",
         "risk": "read",
         "argv": ["-m", "traceglass", "find", "{args.query}"],
         "args": [["query", "keyword", "what to look for"]],
         "timeout_s": 120}
      ]
    }

Safety is structural, not hopeful:

* Every literal argv token is re-validated by the runner against
  ``[A-Za-z0-9._-]{1,64}`` — a manifest cannot smuggle ``/``, ``;``, ``$`` or a
  path into a command line, and substitutions are validated per argument kind.
* ``risk`` must be one of read/confirm/blocked; anything else is refused.
* At most :data:`MAX_ACTIONS` actions; ids must be plain identifiers.
* A manifest that fails to parse yields **no** actions and a loud status — a
  broken module must never silently look healthy.

No manifest → the module registers as connected-but-quiet (no actions), never as
"ready": the command center should not pretend to know another program's verbs.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from ..core.module_path import TRACEGLASS as _SPEC
from ..core.registry import REGISTRY, Action

MODULE_ID = "traceglass"
MANIFEST_NAME = "scryvane.module.json"
MAX_ACTIONS = 24
MAX_PROBE_SECONDS = 25
MAX_MANIFEST_BYTES = 128 * 1024

#: same rule the runner applies to literal argv tokens — enforced here too so a
#: bad manifest is rejected at registration instead of producing a dead tile.
_LITERAL_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
PLACEHOLDER_RE = re.compile(r"^\{args\.[a-z][a-z0-9_]{0,31}\}$")

_A = Action
_R = REGISTRY


def _checkout() -> str | None:
    return _SPEC.find()


def _read_manifest(path: str) -> tuple[dict[str, Any] | None, str]:
    """Parse the manifest. Returns (data, error) — never raises."""
    full = os.path.join(path, MANIFEST_NAME)
    if not os.path.isfile(full):
        return None, "no manifest"
    try:
        size = os.path.getsize(full)
        if size > MAX_MANIFEST_BYTES:
            return None, f"manifest too large ({size} bytes)"
        with open(full, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return None, f"manifest unreadable: {type(exc).__name__}"
    if not isinstance(data, dict):
        return None, "manifest is not an object"
    return data, ""


def _clean(text: Any, limit: int = 200) -> str:
    if not isinstance(text, str):
        return ""
    return "".join(ch for ch in text if ch.isprintable())[:limit].strip()


def _interpreter_for(path: str, data: dict[str, Any]) -> str | None:
    """Resolve an optional `python` from the manifest to a checked absolute path.

    Relative paths are resolved inside the checkout; anything that escapes it,
    is not executable, or is not a python is discarded (the runner falls back to
    Scryvane's own interpreter, and the module simply reports that its
    environment is missing).

    The escape check runs on the logical path, because a venv's ``bin/python``
    is a symlink out to the system interpreter; the link target is checked
    separately so it must still be a python.
    """
    raw = data.get("python")
    if not isinstance(raw, str) or not raw.strip():
        return None
    candidate = raw.strip()
    if not os.path.isabs(candidate):
        candidate = os.path.join(path, candidate)
    candidate = os.path.normpath(candidate)
    root = os.path.normpath(path)
    if not candidate.startswith(root + os.sep):
        return None
    if not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
        return None
    if not os.path.basename(candidate).startswith("python"):
        return None
    if not os.path.basename(os.path.realpath(candidate)).startswith("python"):
        return None
    return candidate


def _cli_usable(path: str | None, python: str | None) -> tuple[bool, str]:
    """Can the module's CLI actually be imported?

    A module whose dependencies are missing must not advertise working tiles,
    so this asks the interpreter once, cheaply, before registering anything.
    """
    if not path:
        return False, "no checkout"
    import subprocess
    import sys

    exe = python or sys.executable
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONPATH": path,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    # probe the package, plus its CLI module when the checkout has one
    targets = [_SPEC.package]
    if os.path.isfile(os.path.join(path, _SPEC.package, "cli.py")):
        targets.append(f"{_SPEC.package}.cli")
    code = "; ".join(f"import {name}" for name in targets)
    try:
        proc = subprocess.run(
            [exe, "-c", code],
            env=env, cwd=path, timeout=MAX_PROBE_SECONDS,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, "probe failed"
    if proc.returncode == 0:
        return True, ""
    tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
    reason = tail[-1] if tail else f"exit {proc.returncode}"
    if "ModuleNotFoundError" in reason:
        return False, "missing Python dependencies"
    return False, reason[:160]


def _actions_from(data: dict[str, Any],
                  python: str | None = None) -> tuple[list[Action], str]:
    raw = data.get("actions")
    if raw is None:
        return [], ""
    if not isinstance(raw, list):
        return [], "actions must be a list"
    if len(raw) > MAX_ACTIONS:
        return [], f"too many actions ({len(raw)} > {MAX_ACTIONS})"
    out: list[Action] = []
    for entry in raw:
        if not isinstance(entry, dict):
            return [], "action entry is not an object"
        aid = _clean(entry.get("id"), 64)
        argv = entry.get("argv")
        risk = entry.get("risk", "read")
        if not aid or not isinstance(argv, list) or not argv:
            return [], f"action '{aid or '?'}' is missing id/argv"
        if not all(isinstance(tok, str) for tok in argv):
            return [], f"action '{aid}' has a non-string argv token"
        for tok in argv:
            if PLACEHOLDER_RE.match(tok):
                continue
            if not _LITERAL_RE.fullmatch(tok):
                return [], (f"action '{aid}' has an unsafe argv token: "
                            f"{tok[:40]!r}")
        if risk not in ("read", "confirm", "blocked"):
            return [], f"action '{aid}' has an invalid risk"
        args: list[tuple[str, str, str]] = []
        for item in entry.get("args") or []:
            if (not isinstance(item, (list, tuple)) or len(item) != 3
                    or not all(isinstance(x, str) for x in item)):
                return [], f"action '{aid}' has a malformed arg spec"
            name, kind, doc = item
            if kind not in ("keyword", "identifier"):
                return [], f"action '{aid}' has an invalid arg kind"
            args.append((_clean(name, 32), kind, _clean(doc, 120)))
        tags = entry.get("tags") or []
        out.append(
            _A(
                id=aid,
                module=MODULE_ID,
                label=_clean(entry.get("label"), 80) or aid,
                description=_clean(entry.get("description"), 300),
                risk=risk,
                argv=tuple(argv),
                args=tuple(args),
                tags=tuple(_clean(t, 24) for t in tags if isinstance(t, str)),
                network=bool(entry.get("network", False)),
                mutating=bool(entry.get("mutating", False)),
                timeout_s=max(5, min(int(entry.get("timeout_s", 120) or 120), 900)),
                pythonpath=(_checkout() or "",),
                python=python,
            )
        )
    return out, ""


def register(force: bool = False) -> None:
    if force:                                   # module reconnect: start clean
        _R.clear_module(MODULE_ID)

    path = _checkout()
    available = path is not None
    data: dict[str, Any] | None = None
    python: str | None = None
    version = ""
    note = ""
    actions: list[Action] = []

    if available:
        data, merr = _read_manifest(path or "")
        python = _interpreter_for(path or "", data or {})
        if data is None:
            note = ("connected — no scryvane.module.json, so no actions are "
                    "exposed" if merr == "no manifest"
                    else f"manifest problem: {merr}")
        else:
            version = _clean(data.get("version"), 32)
            actions, aerr = _actions_from(data, python)
            if aerr:
                note = f"manifest rejected: {aerr}"

        # A module whose own dependencies are missing must not advertise
        # tiles that would fail: ask its CLI once (only if there is something
        # to advertise), then report honestly.
        usable, why = _cli_usable(path, python) if actions else (True, "")
        if not usable:
            note = (f"connected — its CLI is not runnable here ({why}); create "
                    f"its environment (e.g. python3 -m venv {path}/.venv && "
                    f"{path}/.venv/bin/pip install -e {path}) and reconnect")
            actions = []

    if not available:
        description = (
            "Public-data research workbench (people / domains / IPs / URLs / "
            "emails / usernames). Checkout not found — clone it beside "
            "Scryvane or set SCRYVANE_TRACEGLASS_DIR. Scryvane itself keeps "
            "running standalone."
        )
        status = "unavailable"
    elif note:
        description = f"Traceglass checkout found ({path}). {note}."
        status = "connected"
    else:
        description = _clean((data or {}).get("description"), 300) or (
            "Public-data research workbench, driven headlessly through its CLI."
        )
        status = "ready"

    _R.register_module(
        {
            "id": MODULE_ID,
            "name": "Traceglass",
            "description": description,
            "enabled": True,
            "available": available,
            "status": status,
            "version": version,
            "source": _SPEC.repo,
        }
    )

    existing = {a["id"] for a in _R.list_actions(MODULE_ID)}
    for act in actions:
        if act.full_id not in existing:      # idempotent: bootstrap may re-run
            _R.register_action(act)
