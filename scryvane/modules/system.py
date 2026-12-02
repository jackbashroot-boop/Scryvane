"""Scryvane's own module: self-update controls.

The update engine lives in :mod:`scryvane.core.updater`. Exposing it as a
registry module (rather than a bespoke HTTP endpoint) means the update path
inherits everything the runner and the registry already guarantee — session
token, Host/Origin checks, rate limits, two-step confirmation for the mutating
action, audit logging, bounded output and process-group kill on timeout.

Risk levels are deliberate:

* ``update-status``  read      — local only, no network, cheap.
* ``update-check``   read      — talks to the remote, changes nothing.
* ``update-apply``   confirm   — pulls code and then runs it. This is the most
  powerful action in the program, so it is two-step and audited.
"""

from __future__ import annotations

import os

from ..core.registry import REGISTRY, Action

MODULE_ID = "system"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_A = Action
_R = REGISTRY


def _act(**kwargs) -> Action:
    kwargs.setdefault("pythonpath", (ROOT,))
    return Action(**kwargs)


def register(version: str = "", force: bool = False) -> None:
    if force:                                   # module reconnect: start clean
        _R.clear_module(MODULE_ID)
    _R.register_module(
        {
            "id": MODULE_ID,
            "name": "Scryvane Core",
            "description": (
                "The command center itself: version, and the automatic update "
                "engine that pulls Scryvane and its modules from their repos."
            ),
            "enabled": True,
            "available": True,
            "status": "ready",
            "version": version,
            "source": "github.com/jackbashroot-boop/Scryvane",
        }
    )

    actions = [
        _act(
            id="update-status",
            module=MODULE_ID,
            label="Update · status",
            description=(
                "Show the local version of Scryvane and every module checkout. "
                "No network access."
            ),
            risk="read",
            argv=("-m", "scryvane.core.updater", "--status"),
            tags=("update", "readonly"),
            timeout_s=60,
        ),
        _act(
            id="update-check",
            module=MODULE_ID,
            label="Update · check",
            description=(
                "Ask each repository whether new commits exist. Reads only — "
                "nothing is fetched into the working tree."
            ),
            risk="read",
            network=True,
            argv=("-m", "scryvane.core.updater", "--check"),
            tags=("update", "network"),
            timeout_s=180,
        ),
        _act(
            id="update-apply",
            module=MODULE_ID,
            label="Update · pull & apply",
            description=(
                "Fast-forward Scryvane and any module checkouts to their "
                "upstream branches, then reload the program. Refuses if a "
                "checkout has uncommitted changes or diverged history."
            ),
            risk="confirm",
            network=True,
            mutating=True,
            argv=("-m", "scryvane.core.updater", "--apply"),
            tags=("update", "network", "mutating"),
            timeout_s=300,
        ),
    ]
    existing = {a["id"] for a in _R.list_actions(MODULE_ID)}
    for act in actions:
        if act.full_id not in existing:      # idempotent: bootstrap may re-run
            _R.register_action(act)
