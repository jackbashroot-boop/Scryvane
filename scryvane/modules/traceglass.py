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


def _actions_from(data: dict[str, Any]) -> tuple[list[Action], str]:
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
            )
        )
    return out, ""


def register(force: bool = False) -> None:
    if force:                                   # module reconnect: start clean
        _R.clear_module(MODULE_ID)
    path = _checkout()
    available = path is not None
    version = ""
    note = ""
    actions: list[Action] = []

    if available:
        data, err = _read_manifest(path or "")
        if data is None:
            note = ("connected — no scryvane.module.json, so no actions are "
                    "exposed" if err == "no manifest" else f"manifest problem: {err}")
        else:
            version = _clean(data.get("version"), 32)
            actions, err = _actions_from(data)
            if err:
                note = f"manifest rejected: {err}"

    if not available:
        description = (
            "People / places / items finder. Checkout not found — clone it "
            "beside Scryvane or set SCRYVANE_TRACEGLASS_DIR. Scryvane itself "
            "keeps running standalone."
        )
        status = "unavailable"
    elif note:
        description = f"Traceglass checkout found ({path}). {note}."
        status = "connected"
    else:
        description = _clean(
            (data or {}).get("description"), 300
        ) or "People / places / items finder, driven headlessly through its CLI."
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
