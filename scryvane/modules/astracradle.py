"""AstraCradle module adapter.

Every action maps to a flag from AstraCradle's own CLI (`python -m
astracradle --flag`), executed via the hardened runner. Only flags that
are safe, non-interactive, and non-destructive are exposed as `read`
actions; state-changing ones require two-step confirmation; uninstall /
data-deletion flags are deliberately NOT registered at all.
"""

from __future__ import annotations

import os

from ..core.registry import REGISTRY, Action

MODULE_ID = "astracradle"
PY = "-m"
PKG = "astracradle"

# Where the AstraCradle checkout lives — resolved by one shared helper so the
# adapter, the tests and the gauntlet can never disagree about availability.
from ..core.astra_path import resolved as _resolved_astra_dir

_ASTRA_DIR = _resolved_astra_dir()
PYTHONPATH = (_ASTRA_DIR,)

_A = Action
_R = REGISTRY


def _act(**kwargs) -> Action:  # inject the module's PYTHONPATH into every action
    kwargs.setdefault("pythonpath", PYTHONPATH)
    return Action(**kwargs)


def register(force: bool = False) -> None:
    if force:                                   # module reconnect: start clean
        _R.clear_module(MODULE_ID)
    available = os.path.isdir(_ASTRA_DIR)
    _R.register_module(
        {
            "id": MODULE_ID,
            "name": "AstraCradle",
            "description": (
                "Local PC optimizer, system diagnostics & self-healing studio. "
                "Invoked headlessly through its CLI; no GUI process is kept alive."
                if available else
                "Checkout not found — set SCRYVANE_ASTRA_DIR. Scryvane itself "
                "runs fully standalone without it."
            ),
            "enabled": True,
            "available": available,
            "status": "ready" if available else "unavailable",
            "version": "2.8.0" if available else "",
            "source": "github.com/jackbashroot-boop/AstraCradle",
        }
    )

    actions = [
        # --- read-only diagnostics -------------------------------------
        _act(
            id="diagnose",
            module=MODULE_ID,
            label="Run diagnostics",
            description="8-subsystem diagnostics + playbook report.",
            risk="read",
            argv=(PY, PKG, "--diagnose"),
            tags=("diagnostics",),
            timeout_s=180,
        ),
        _act(
            id="widget-status",
            module=MODULE_ID,
            label="Health snapshot",
            description="Compact JSON health/CPU/RAM status line.",
            risk="read",
            argv=(PY, PKG, "--widget-status"),
            tags=("telemetry",),
            timeout_s=60,
        ),
        _act(
            id="self-check",
            module=MODULE_ID,
            label="Forensic self-check",
            description="Silent 7-invariant self-heal & forensic audit.",
            risk="confirm",
            argv=(PY, PKG, "--self-check"),
            tags=("diagnostics", "self-heal"),
            timeout_s=180,
            mutating=True,
        ),
        _act(
            id="list-modules",
            module=MODULE_ID,
            label="List modules",
            description="Show AstraCradle modules, enabled state & bundle presets.",
            risk="read",
            argv=(PY, PKG, "--list-modules"),
            tags=("introspection",),
            timeout_s=60,
        ),
        _act(
            id="battery-report",
            module=MODULE_ID,
            label="Battery report",
            description="Battery wear %, cycle count, watts & wake-locks.",
            risk="read",
            argv=(PY, PKG, "--battery-report"),
            tags=("hardware",),
            timeout_s=60,
        ),
        _act(
            id="scan-usb",
            module=MODULE_ID,
            label="USB & BadUSB scan",
            description="List USB/peripheral hardware and run BadUSB check.",
            risk="read",
            argv=(PY, PKG, "--scan-usb"),
            tags=("hardware", "security"),
            timeout_s=90,
        ),
        _act(
            id="conflicts",
            module=MODULE_ID,
            label="Tool conflict check",
            description="Check for overlapping DNS/fan/optimizer tools.",
            risk="read",
            argv=(PY, PKG, "--conflicts"),
            tags=("diagnostics",),
            timeout_s=90,
        ),
        _act(
            id="scan-settings",
            module=MODULE_ID,
            label="Settings scan",
            description="Scan user settings profile for issues (no reload).",
            risk="read",
            argv=(PY, PKG, "--scan-settings"),
            tags=("diagnostics",),
            timeout_s=60,
        ),
        _act(
            id="commands-list",
            module=MODULE_ID,
            label="Stored commands",
            description="List install & custom commands stored in commands.db.",
            risk="read",
            argv=(PY, PKG, "--commands-list"),
            tags=("introspection",),
            timeout_s=60,
        ),
        _act(
            id="deps-status",
            module=MODULE_ID,
            label="Dependency status",
            description="Dependency library status with install commands.",
            risk="read",
            argv=(PY, PKG, "--deps-status"),
            tags=("introspection",),
            timeout_s=60,
        ),
        _act(
            id="version",
            module=MODULE_ID,
            label="Version",
            description="Print AstraCradle version banner.",
            risk="read",
            argv=(PY, PKG, "-V"),
            tags=("introspection",),
            timeout_s=30,
        ),
        _act(
            id="help-topic",
            module=MODULE_ID,
            label="Knowledge base search",
            description="Search offline troubleshooting KB by keyword.",
            risk="read",
            argv=(PY, PKG, "--help-topic", "{args.keyword}"),
            args=(("keyword", "keyword", "search phrase"),),
            tags=("knowledge",),
            timeout_s=60,
        ),
        _act(
            id="lookup-pid",
            module=MODULE_ID,
            label="Process lookup",
            description="Plain-English description of a PID or process name (offline).",
            risk="read",
            argv=(PY, PKG, "--lookup-pid", "{args.target}", "--no-web"),
            args=(("target", "keyword", "PID or process name"),),
            tags=("processes",),
            timeout_s=60,
        ),
        # --- network-touching reads (visible as such) --------------------
        _act(
            id="bufferbloat-test",
            module=MODULE_ID,
            label="Bufferbloat test",
            description="Gateway/DNS idle vs loaded RTT grade. Sends network traffic.",
            risk="confirm",
            argv=(PY, PKG, "--bufferbloat-test"),
            tags=("network",),
            timeout_s=180,
            network=True,
        ),
        _act(
            id="full-discovery",
            module=MODULE_ID,
            label="Full PC discovery",
            description="Comprehensive local discovery across all subsystems (heavy).",
            risk="confirm",
            argv=(PY, PKG, "--full-discovery"),
            tags=("diagnostics", "heavy"),
            timeout_s=600,
        ),
        # --- mutating (always two-step) ----------------------------------
        _act(
            id="fix-safe",
            module=MODULE_ID,
            label="Fix everything (safe)",
            description="Reversible 1-click safe optimization pass. Can change settings.",
            risk="confirm",
            argv=(PY, PKG, "--fix-safe"),
            tags=("optimize", "mutating"),
            timeout_s=600,
            mutating=True,
        ),
        _act(
            id="passive-check",
            module=MODULE_ID,
            label="Passive incremental check",
            description="Low-CPU passive file check; detects newly installed programs.",
            risk="confirm",
            argv=(PY, PKG, "--passive-check"),
            tags=("diagnostics", "mutating"),
            timeout_s=300,
            mutating=True,
        ),
        _act(
            id="quit-gui",
            module=MODULE_ID,
            label="Close AstraCradle GUI",
            description="Gracefully close any running AstraCradle GUI instance.",
            risk="confirm",
            argv=(PY, PKG, "--quit"),
            tags=("lifecycle", "mutating"),
            timeout_s=60,
            mutating=True,
        ),
        # --- deliberately blocked (registered so the UI can explain why) --
        _act(
            id="uninstall",
            module=MODULE_ID,
            label="Uninstall (blocked)",
            description="Blocked by Scryvane policy — run interactively if truly needed.",
            risk="blocked",
            argv=(PY, PKG, "--uninstall"),
            tags=("blocked",),
        ),
        _act(
            id="wifi-optimize",
            module=MODULE_ID,
            label="Wi-Fi optimize (blocked)",
            description="Blocked by Scryvane policy — changes live network state.",
            risk="blocked",
            argv=(PY, PKG, "--wifi-optimize"),
            tags=("blocked",),
        ),
    ]

    for act in actions:
        _R.register_action(act)
