"""Stack matrix: Scryvane alone, with each module, and with both.

Four deployments are supported and all four are things people actually run:

    A  scryvane                 (nothing else installed)
    B  scryvane + AstraCradle
    C  scryvane + Traceglass
    D  scryvane + both

For each one this stage boots the real server with that configuration and
checks two things that must never drift apart:

  1. **Agreement** — what `/api/modules` reports must equal what the shared
     resolver says. The UI saying "ready" while the tests say "skipped" is the
     exact bug class this stage exists for.
  2. **It actually runs** — a module that claims to be ready is executed
     through the hardened runner, and its output is inspected. A module that
     registers but cannot run is a lie.

A module that is simply not installed is a supported state: that is a note,
not a finding.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    ROOT, Reporter, Rig, stage_args,
)

STAGE = "q9-stack"
MOCK_TRACEGLASS = ROOT / "scryvane" / "tests" / "fixtures" / "mock_traceglass"
TERMINAL = ("done", "failed", "timeout", "killed", "rejected")


def _api(base: str, path: str, token: str, *, method: str = "GET",
         body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("X-Scryvane-Token", token)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except Exception:
            return exc.code, {}
    except Exception as exc:  # connection reset etc.
        return 0, {"error": f"{type(exc).__name__}"}


def _resolver_says(root: Path, env: dict[str, str]) -> dict[str, bool]:
    """Ask the *child* environment what it can see.

    The stage process lives in the real checkout, so its own module_path would
    resolve against the wrong tree. Running the resolver inside the
    configuration under test is the only honest comparison.
    """
    code = (
        "import json;from scryvane.core.module_path import SPECS;"
        "print(json.dumps({s.module_id: s.available() for s in SPECS}))"
    )
    child_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONPATH": str(root),
    }
    child_env.update(env)
    try:
        out = subprocess.run([sys.executable, "-c", code], cwd=str(root),
                             env=child_env, capture_output=True, text=True,
                             timeout=30)
        return json.loads(out.stdout.strip() or "{}")
    except Exception:
        return {}


def _wait_task(base: str, token: str, tid: str, seconds: float = 25.0) -> dict:
    deadline = time.time() + seconds
    task: dict = {}
    while time.time() < deadline:
        _, payload = _api(base, f"/api/tasks/{tid}", token)
        task = payload.get("task") or {}
        if task.get("status") in TERMINAL:
            return task
        time.sleep(0.2)
    return task


def _shadow_root(tmp: Path) -> Path:
    """Copy the package into a private root for one configuration.

    Why: `module_path` derives the repo root from `__file__`, and this repo
    keeps AstraCradle vendored beside the package — so a configuration that is
    supposed to have *no* modules would still find one. Running from a copy
    makes "absent" genuinely absent. The art directory is symlinked (several
    MB, and irrelevant to module wiring).
    """
    root = tmp / "root"
    root.mkdir()
    shutil.copytree(
        ROOT / "scryvane", root / "scryvane",
        ignore=shutil.ignore_patterns("__pycache__", "art", "reports", "rounds",
                                      "*.jsonl"),
    )
    os.symlink(ROOT / "scryvane" / "art", root / "scryvane" / "art")
    return root


def _run_config(rep: Reporter, name: str, *, astra: bool, glass: bool) -> None:
    from scryvane.core.module_path import ASTRACRADLE, TRACEGLASS

    tmp = Path(tempfile.mkdtemp(prefix=f"scryvane-stack-{name}-"))
    local_root = _shadow_root(tmp)
    astra_dir = ASTRACRADLE.find() if astra else str(tmp / "absent-astracradle")
    if astra and not astra_dir:
        rep.note(f"{name}: no AstraCradle checkout on this machine — "
                 f"AstraCradle run skipped for this configuration")
        astra = False
        astra_dir = str(tmp / "absent-astracradle")

    glass_env = str(tmp / "absent-traceglass")
    if glass:
        shutil.copytree(MOCK_TRACEGLASS, tmp / "Traceglass")
        glass_env = str(tmp / "Traceglass")

    old_env = {k: os.environ.get(k) for k in ("SCRYVANE_ASTRA_DIR",
                                              "SCRYVANE_TRACEGLASS_DIR")}
    os.environ["SCRYVANE_TRACEGLASS_DIR"] = glass_env
    os.environ["SCRYVANE_ASTRA_DIR"] = astra_dir
    rig = None
    try:
        rig = Rig(label=f"q9-{name}", astra_dir=astra_dir,
                  root=local_root).start()
        _, payload = _api(rig.base, "/api/modules", rig.token)
        mods = {m["id"]: m for m in payload.get("modules", [])}

        seen = _resolver_says(local_root, {"SCRYVANE_ASTRA_DIR": astra_dir,
                                            "SCRYVANE_TRACEGLASS_DIR": glass_env})
        for spec, wanted in ((ASTRACRADLE, astra), (TRACEGLASS, glass)):
            entry = mods.get(spec.module_id, {})
            if not entry:
                rep.finding("stack/missing-module", "high",
                            f"{name}: {spec.module_id} is not registered at all")
                continue
            resolved = bool(seen.get(spec.module_id))
            if bool(entry.get("available")) != resolved:
                rep.finding("stack/disagreement", "high",
                            f"{name}: API says {spec.module_id} available="
                            f"{entry.get('available')}, the resolver in that "
                            f"very environment says {resolved}")
            if resolved != wanted:
                rep.finding("stack/wiring", "medium",
                            f"{name}: expected {spec.module_id} present={wanted}, "
                            f"resolver says {resolved}")
            if not wanted and entry.get("status") != "unavailable":
                rep.note(f"{name}: {spec.module_id} absent, status="
                         f"{entry.get('status')}")

        if "system" not in mods:
            rep.finding("stack/missing-core", "high",
                        f"{name}: the system (update) module is missing")

        # -- execute something real from each ready module -----------------
        if astra and mods.get("astracradle", {}).get("available"):
            code, body = _api(rig.base, "/api/execute", rig.token, method="POST",
                              body={"action_id": "astracradle.version"})
            tid = (body.get("task") or {}).get("id")
            if code != 200 or not tid:
                rep.finding("stack/astra-run", "high",
                            f"{name}: astracradle.version would not start "
                            f"({code} {str(body)[:120]})")
            else:
                task = _wait_task(rig.base, rig.token, tid)
                if task.get("status") != "done":
                    rep.finding("stack/astra-run", "high",
                                f"{name}: astracradle.version → {task.get('state')}")
                rep.bump("astra_runs")

        if glass and mods.get("traceglass", {}).get("status") == "ready":
            code, body = _api(rig.base, "/api/execute", rig.token, method="POST",
                              body={"action_id": "traceglass.find",
                                    "args": {"query": "ada"}})
            tid = (body.get("task") or {}).get("id")
            if code != 200 or not tid:
                rep.finding("stack/glass-run", "high",
                            f"{name}: traceglass.find would not start "
                            f"({code} {str(body)[:120]})")
            else:
                task = _wait_task(rig.base, rig.token, tid)
                out = (task.get("stdout") or "") + (task.get("stderr") or "")
                if task.get("status") != "done":
                    rep.finding("stack/glass-run", "high",
                                f"{name}: traceglass.find → {task.get('state')}: "
                                f"{out[:200]}")
                elif "ada" not in out.lower():
                    rep.finding("stack/glass-output", "high",
                                f"{name}: traceglass.find found nothing: {out[:200]}")
                rep.bump("glass_runs")

        rep.bump("configs")
        rep.note(f"{name}: ok — modules seen: {', '.join(sorted(mods))}")
    finally:
        if rig:
            rig.stop()
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    _base, _token, _pid = stage_args(sys.argv[1:])
    rep = Reporter(STAGE)
    started = time.time()
    try:
        _run_config(rep, "A-alone", astra=False, glass=False)
        _run_config(rep, "B-astra", astra=True, glass=False)
        _run_config(rep, "C-traceglass", astra=False, glass=True)
        _run_config(rep, "D-both", astra=True, glass=True)
    finally:
        rep.counters["elapsed_s"] = int(time.time() - started)
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
