"""Action registry — the single source of truth for what the command
center may execute.

Modules register actions with:
  * id          strict identifier (used by buttons AND typed commands)
  * risk        "read"     -> safe, runs immediately
                "confirm"  -> requires two-step confirmation token
                "blocked"  -> registered but refuses to run (dangerous)
  * argv        an *executed-from-template* argument list — NEVER a shell
                string. Templates may embed {args.<name>} placeholders that
                are validated by the declared validator before substitution.

The runner refuses any action not present in this registry, and any argv
that fails validation. There is intentionally no "raw argv" escape hatch.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .security import SecurityError, validate_identifier


@dataclass(frozen=True)
class Action:
    id: str
    module: str
    label: str
    description: str
    risk: str                      # read | confirm | blocked
    argv: tuple[str, ...]          # template, e.g. ("-m", "astracradle", "--diagnose")
    args: tuple[tuple[str, str, str], ...] = ()   # (name, kind, placeholder-doc)
    # kinds: "keyword" (validated free text) | "identifier"
    confirm_id: str | None = None  # reserved: template uses {args.<name>}
    tags: tuple[str, ...] = ()
    timeout_s: int = 120
    network: bool = False          # action may perform network I/O
    mutating: bool = False         # action can change system state
    confirm_token: str | None = None  # filled at runtime for two-step flow
    pythonpath: tuple[str, ...] = ()   # extra sys.path entries for the child
    #: interpreter to run the child with. ``None`` = Scryvane's own python.
    #: Only used for modules that ship their own environment (a venv); the
    #: runner refuses anything that is not an executable python inside the
    #: module's checkout.
    python: str | None = None

    @property
    def full_id(self) -> str:
        return f"{self.module}.{self.id}"


@dataclass
class PendingConfirm:
    action_id: str
    token: str
    expires_at: float
    payload: dict[str, Any] = field(default_factory=dict)


class Registry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._actions: dict[str, Action] = {}
        self._modules: dict[str, dict[str, Any]] = {}
        self._confirms: dict[str, PendingConfirm] = {}

    # -- modules ----------------------------------------------------------
    def register_module(self, meta: dict[str, Any]) -> None:
        mid = validate_identifier(meta["id"])
        with self._lock:
            self._modules[mid] = {
                "id": mid,
                "name": meta.get("name", mid),
                "description": meta.get("description", ""),
                "enabled": bool(meta.get("enabled", True)),
                "available": bool(meta.get("available", True)),
                "status": meta.get("status", "ready"),
                "version": meta.get("version", ""),
                "source": meta.get("source", ""),
            }

    def set_module_enabled(self, module_id: str, enabled: bool) -> None:
        mid = validate_identifier(module_id)
        with self._lock:
            if mid not in self._modules:
                raise SecurityError("unknown module", 404)
            self._modules[mid]["enabled"] = enabled

    # -- actions ----------------------------------------------------------
    def register_action(self, action: Action) -> None:
        validate_identifier(action.id)
        validate_identifier(action.module)
        if action.risk not in ("read", "confirm", "blocked"):
            raise ValueError(f"bad risk for {action.id}: {action.risk}")
        key = action.full_id
        with self._lock:
            if key in self._actions:
                raise ValueError(f"duplicate action {key}")
            self._actions[key] = action

    def get(self, full_id: str) -> Action:
        # full_id = "module.action" — validate both halves strictly.
        if not isinstance(full_id, str) or full_id.count(".") != 1:
            raise SecurityError("malformed action id")
        module, _, action = full_id.partition(".")
        validate_identifier(module)
        validate_identifier(action)
        with self._lock:
            act = self._actions.get(full_id)
            if act is None:
                raise SecurityError("unknown action", 404)
            meta = self._modules.get(module, {})
            if not meta.get("enabled", False):
                raise SecurityError("module disabled", 403)
            if not meta.get("available", True):
                raise SecurityError(
                    "module unavailable — its program was not found on this "
                    "machine (Scryvane keeps running standalone)",
                    403,
                )
            return act

    def clear_module(self, module_id: str) -> int:
        """Drop a module's actions so an adapter can re-register them.

        Used when a module checkout is updated underneath a running server:
        re-registering without clearing would hit duplicate ids (and worse,
        leave the old, stale actions in place).
        """
        mid = validate_identifier(module_id)
        with self._lock:
            keys = [k for k, a in self._actions.items() if a.module == mid]
            for key in keys:
                self._actions.pop(key, None)
            return len(keys)

    def list_actions(self, module: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for a in self._actions.values():
                if module and a.module != module:
                    continue
                out.append(
                    {
                        "id": a.full_id,
                        "module": a.module,
                        "label": a.label,
                        "description": a.description,
                        "risk": a.risk,
                        "args": [{"name": n, "kind": k, "doc": d} for n, k, d in a.args],
                        "tags": list(a.tags),
                        "network": a.network,
                        "mutating": a.mutating,
                        "timeout_s": a.timeout_s,
                        # Which interpreter runs it; None means Scryvane's own.
                        # Surfaced so the UI can show a module running under
                        # its own virtualenv instead of hiding that fact.
                        "python": a.python,
                    }
                )
            return out

    def list_modules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(m) for m in self._modules.values()]

    # -- two-step confirmations ------------------------------------------
    def put_confirm(self, token: str, pending: PendingConfirm) -> None:
        with self._lock:
            # Bound + sweep.
            now = pending.expires_at
            for k in [k for k, v in self._confirms.items() if v.expires_at < now]:
                self._confirms.pop(k, None)
            if len(self._confirms) >= 32:
                oldest = min(self._confirms, key=lambda k: self._confirms[k].expires_at)
                self._confirms.pop(oldest, None)
            self._confirms[token] = pending

    def pop_confirm(self, token: str) -> PendingConfirm | None:
        with self._lock:
            return self._confirms.pop(token, None)

    def peek_confirm(self, token: str, action_id: str, args: dict[str, Any]) -> bool:
        """Validate a pending confirmation WITHOUT consuming it.

        Lets the execute path answer definitive 403s for dead confirmations
        before applying temporary gates (cooldown → 429) that must not burn
        a still-valid confirmation.
        """
        with self._lock:
            pending = self._confirms.get(token)
            if pending is None or pending.expires_at < time.time():
                return False
            return (pending.action_id == action_id
                    and pending.payload.get("args") == args)

    def take_confirm(self, token: str, action_id: str, args: dict[str, Any]) -> PendingConfirm | None:
        """Atomically validate-then-consume a pending confirmation.

        A mismatched replay (wrong action / tampered args) must NOT destroy
        the legitimately pending confirmation — only an exact, unexpired
        match consumes it.
        """
        with self._lock:
            pending = self._confirms.get(token)
            if pending is None:
                return None
            if pending.expires_at < time.time():
                self._confirms.pop(token, None)
                return None
            if pending.action_id != action_id or pending.payload.get("args") != args:
                return None   # reject attacker's replay, keep owner's pending
            return self._confirms.pop(token, None)


# Process-wide registry instance.
REGISTRY = Registry()
