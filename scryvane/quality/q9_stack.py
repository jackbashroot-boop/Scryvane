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


def _real_traceglass() -> str | None:
    """The real TraceGlass checkout, but only if it can actually run here.

    The stage prefers a genuine TraceGlass install; the fixture stands in when
    the machine has none. The rule is the same one the adapter applies: a
    checkout whose dependencies are missing is *not* a usable module, so it
    must not be exercised as if its tiles worked.
    """
    try:
        from scryvane.core.module_path import TRACEGLASS
        from scryvane.modules import traceglass as adapter
    except Exception:
        return None
    path = TRACEGLASS.find()
    if not path:
        return None
    try:
        data, err = adapter._read_manifest(path)          # noqa: SLF001
        if err or not data:
            return None
        python = adapter._interpreter_for(path, data)      # noqa: SLF001
        usable, _why = adapter._cli_usable(path, python)   # noqa: SLF001
        return path if usable else None
    except Exception:
        return None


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
    glass_source = "none"
    if glass:
        real = _real_traceglass()
        if real:
            # Exercise the genuine article — its own venv, its own verbs.
            glass_env = real
            glass_source = "real"
            rep.note(f"{name}: using the real TraceGlass checkout at {real}")
        else:
            shutil.copytree(MOCK_TRACEGLASS, tmp / "Traceglass", symlinks=True)
            glass_env = str(tmp / "Traceglass")
            glass_source = "fixture"
            rep.note(f"{name}: no runnable TraceGlass on this machine — "
                     f"using the fixture module")
        rep.bump(f"glass_source_{glass_source}")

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

        glass_mod = mods.get("traceglass", {})
        if glass and glass_mod.get("status") == "ready":
            # Whatever verbs the module publishes — the real CLI and the
            # fixture have different ones, and this stage must not assume a
            # particular action name exists.
            _, cat = _api(rig.base, "/api/actions", rig.token)
            acts = [a for a in cat.get("actions", [])
                    if a.get("module") == "traceglass" and a.get("risk") != "blocked"]
            if not acts:
                rep.finding("stack/glass-run", "high",
                            f"{name}: traceglass claims ready but publishes no "
                            f"runnable action ({glass_source})")
            else:
                pick = next((a for a in acts if a["id"].endswith(".version")), acts[0])
                call_args = {spec["name"]: "ada" for spec in pick.get("args", [])}
                code, body = _api(rig.base, "/api/execute", rig.token, method="POST",
                                  body={"action_id": pick["id"], "args": call_args})
                tid = (body.get("task") or {}).get("id")
                if code != 200 or not tid:
                    rep.finding("stack/glass-run", "high",
                                f"{name}: {pick['id']} would not start "
                                f"({code} {str(body)[:120]})")
                else:
                    task = _wait_task(rig.base, rig.token, tid)
                    out = (task.get("stdout") or "") + (task.get("stderr") or "")
                    if task.get("status") != "done":
                        rep.finding("stack/glass-run", "high",
                                    f"{name}: {pick['id']} → {task.get('status')}: "
                                    f"{out[:200]}")
                    elif not out.strip():
                        rep.finding("stack/glass-output", "high",
                                    f"{name}: {pick['id']} exited 0 but printed "
                                    f"nothing")
                    elif pick["id"].endswith(".version") and not any(
                            ch.isdigit() for ch in out):
                        rep.finding("stack/glass-output", "high",
                                    f"{name}: {pick['id']} printed no version: "
                                    f"{out[:160]}")
                    elif call_args and "ada" not in out.lower():
                        rep.finding("stack/glass-output", "high",
                                    f"{name}: {pick['id']} ignored its argument: "
                                    f"{out[:200]}")
                    rep.bump(f"glass_runs_{glass_source}")

        rep.bump("configs")
        rep.note(f"{name}: ok — modules seen: {', '.join(sorted(mods))}"
                 f" (traceglass source: {glass_source})")
    finally:
        if rig:
            rig.stop()
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(tmp, ignore_errors=True)


def _traceglass_alone(rep: Reporter) -> None:
    """TraceGlass by itself, with Scryvane nowhere in the picture.

    The stack has to be testable in pieces, not only as a whole: if TraceGlass
    only works when Scryvane launches it, the "integration" is a dependency,
    not an integration. This runs its own venv's CLI directly.
    """
    real = _real_traceglass()
    if not real:
        rep.note("traceglass-alone: no runnable TraceGlass checkout on this "
                 "machine — standalone leg skipped (not a failure)")
        return
    from scryvane.modules import traceglass as adapter

    data, _err = adapter._read_manifest(real)              # noqa: SLF001
    python = adapter._interpreter_for(real, data) or sys.executable  # noqa: SLF001
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": os.environ.get("HOME", "/tmp"), "LANG": "C.UTF-8",
           "LC_ALL": "C.UTF-8", "PYTHONPATH": real,
           "PYTHONDONTWRITEBYTECODE": "1"}

    def run(args: list[str]) -> tuple[int, str]:
        try:
            proc = subprocess.run([python, "-m", "traceglass", *args],
                                  cwd=real, env=env, capture_output=True,
                                  text=True, timeout=120)
            return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired:
            return -9, "timeout"
        except OSError as exc:
            return -1, f"{type(exc).__name__}"

    code, out = run(["version"])
    if code != 0 or "traceglass" not in out.lower():
        rep.finding("stack/glass-standalone", "high",
                    f"traceglass-alone: version → rc={code} {out[:200]!r}")
    else:
        rep.bump("glass_alone_version")

    code, out = run(["--help"])
    missing = [v for v in ("scan", "serve", "verify", "version")
               if v not in out.lower()]
    if code != 0 or missing:
        rep.finding("stack/glass-standalone", "medium",
                    f"traceglass-alone: its own help lists no {missing} "
                    f"(rc={code})")
    else:
        rep.bump("glass_alone_help")

    # Its gates must be visible from its own CLI, not only through us.
    code, out = run(["scan", "--help"])
    if code == 0 and "--yes" not in out:
        rep.note("traceglass-alone: scan has no --yes flag any more — the "
                 "manifest's assumption about non-interactive runs is stale")
    rep.note(f"traceglass-alone: {python} in {real} runs its own CLI fine")


def main() -> int:
    _base, _token, _pid = stage_args(sys.argv[1:])
    rep = Reporter(STAGE)
    started = time.time()
    try:
        _run_config(rep, "A-alone", astra=False, glass=False)
        _run_config(rep, "B-astra", astra=True, glass=False)
        _run_config(rep, "C-traceglass", astra=False, glass=True)
        _run_config(rep, "D-both", astra=True, glass=True)
        _traceglass_alone(rep)
    finally:
        rep.counters["elapsed_s"] = int(time.time() - started)
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
