"""Q6 — FAULT INJECTION / CHAOS TESTING.

Deliberately break the parts Scryvane depends on and verify it degrades
honestly instead of falling over:

  A. child-program faults — a fake CLI that prints garbage, dies, hangs,
     floods 1 MB, emits invalid UTF-8, SIGKILLs itself, leaks a grandchild,
     or spews ANSI escapes
  B. environment chaos — corrupt audit log, unwritable log dir, missing web
     asset, a broken AstraCradle checkout, a hard-killed server
  C. control-plane chaos — module disabled mid-flight, clock shift on
     confirmations

A fault is a finding only if Scryvane *breaks* (5xx, crash, hang, leaked
process, unbounded output, silent wrong answer).

Run:  python3 scryvane/quality/q6_faultinject.py [--url URL]
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    PKG, ROOT, Reporter, Rig, alive, extract_token, fetch_token, request,
    stage_args,
)

FAKE_CLI = r'''
import os, sys, time

mode = sys.argv[1] if len(sys.argv) > 1 else "ok"

if mode == "garbage":
    sys.stdout.buffer.write(bytes(range(0, 256)) * 8)
    sys.stdout.flush()
    print("done", flush=True)
elif mode == "exit1":
    sys.stderr.write("boom: simulated failure\n")
    sys.exit(1)
elif mode == "hang":
    print("starting", flush=True)
    time.sleep(600)
elif mode == "flood":
    chunk = "x" * 65536
    for _ in range(24):
        sys.stdout.write(chunk)
    sys.stdout.flush()
elif mode == "badutf8":
    sys.stdout.buffer.write(b"header \xff\xfe\x00\x01 tail\n")
    sys.stdout.flush()
elif mode == "sigkill":
    os.kill(os.getpid(), 9)
elif mode == "orphan":
    import subprocess
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    print("parent done, child left behind", flush=True)
elif mode == "ansi":
    sys.stdout.write("\x1b[31mRED\x1b[0m \x1b]0;title\x07 normal\n")
    sys.stdout.flush()
elif mode == "env":
    print(" ".join(sorted(os.environ)), flush=True)
elif mode == "cwd":
    print(os.getcwd(), flush=True)
elif mode == "nonzero-stderr":
    sys.stderr.write("E" * 400000)
    sys.exit(3)
else:
    print("ok", flush=True)
'''


# --------------------------------------------------------------- part A
def _register(fake_root: str, action_id: str, mode: str, timeout_s: int = 6):
    """Register a throwaway action that runs the fake package via `-m`.

    The runner only permits literal argv tokens ([A-Za-z0-9._-]), which is
    exactly why modules are wired through PYTHONPATH — the fake does the same.
    """
    from scryvane.core.registry import REGISTRY, Action

    mod = "qa" + uuid.uuid4().hex[:6]
    full = f"{mod}.{action_id}"
    REGISTRY.register_module({"id": mod, "name": mod, "description": "",
                              "enabled": True, "available": True})
    REGISTRY.register_action(Action(
        id=action_id, module=mod, label=action_id, description="",
        risk="read",
        argv=("-m", "qafake", mode),
        pythonpath=(fake_root,),
        timeout_s=timeout_s,
    ))
    return full, mod


def _drop_module(mod: str) -> None:
    from scryvane.core.registry import REGISTRY
    with REGISTRY._lock:  # noqa: SLF001
        for k in [k for k in REGISTRY._actions if k.startswith(mod + ".")]:
            REGISTRY._actions.pop(k, None)
        REGISTRY._modules.pop(mod, None)


def child_faults(rep: Reporter, tmp: str) -> None:
    from scryvane.core.runner import MAX_OUTPUT_BYTES, TaskRunner

    fake_root = os.path.join(tmp, "fake_root")
    pkg = os.path.join(fake_root, "qafake")
    os.makedirs(pkg, exist_ok=True)
    with open(os.path.join(pkg, "__init__.py"), "w", encoding="utf-8") as fh:
        fh.write("")
    with open(os.path.join(pkg, "__main__.py"), "w", encoding="utf-8") as fh:
        fh.write(FAKE_CLI)
    runner = TaskRunner(project_dir=str(ROOT))

    cases = [
        ("garbage", {"expect": "no-crash"}),
        ("exit1", {"expect": "failed"}),
        ("hang", {"expect": "timeout"}),
        ("flood", {"expect": "truncated"}),
        ("badutf8", {"expect": "no-crash"}),
        ("sigkill", {"expect": "failed"}),
        ("orphan", {"expect": "timeout-then-reaped"}),
        ("ansi", {"expect": "clean"}),
        ("env", {"expect": "minimal-env"}),
        ("cwd", {"expect": "fixed-cwd"}),
        ("nonzero-stderr", {"expect": "truncated"}),
    ]
    for mode, spec in cases:
        full, mod = _register(fake_root, mode.replace("-", ""), mode, timeout_s=5)
        try:
            t0 = time.time()
            try:
                task = runner.submit(full, {})
            except Exception as exc:  # noqa: BLE001
                rep.finding("fault/submit-raised", "critical",
                            f"{mode}: submit raised {type(exc).__name__}: {exc}")
                continue
            done = runner.wait(task.id, timeout=30)
            took = time.time() - t0
            rep.bump("fault_cases")

            if took > 25:
                rep.finding("fault/hung", "high",
                            f"{mode}: task took {took:.1f}s (timeout_s=5)")
            if done.status not in ("done", "failed", "cancelled", "timeout",
                                   "killed", "rejected"):
                rep.finding("fault/bad-status", "high",
                            f"{mode}: task status {done.status!r}")
            if done.status == "done" and done.exit_code not in (0, None):
                rep.finding("fault/status-lie", "high",
                            f"{mode}: status=done but exit_code={done.exit_code}")

            out, err = done.stdout or "", done.stderr or ""

            if mode == "exit1" and done.status == "done":
                rep.finding("fault/exit-ignored", "critical",
                            "exit code 1 reported as success")
            if mode == "hang":
                if done.status != "timeout" and "timed out" not in (
                        done.error or "").lower():
                    rep.finding("fault/hang-not-killed", "critical",
                                f"hung child not reported as timeout: "
                                f"status={done.status} error={done.error!r}")
            if mode in ("flood", "nonzero-stderr"):
                if len(out) > MAX_OUTPUT_BYTES + 1024 or len(err) > MAX_OUTPUT_BYTES + 1024:
                    rep.finding("fault/unbounded-output", "critical",
                                f"{mode}: kept {len(out)}B stdout / {len(err)}B stderr")
                elif not done.truncated:
                    rep.finding("fault/truncation-flag", "medium",
                                f"{mode}: output capped but truncated flag not set")
            if mode in ("badutf8", "garbage") and "\ufffd" not in out + err:
                if any(ord(c) > 0xDFFF and ord(c) < 0x110000 for c in out):
                    pass  # fine: decoded somewhat
            if mode == "ansi" and ("\x1b" in out or "\x1b" in err):
                rep.finding("fault/ansi-leak", "medium",
                            "ANSI escapes reached the task output")
            if mode == "env":
                keys = out.split()
                allowed = {"PATH", "PYTHONPATH", "HOME", "LANG", "LC_ALL",
                           "TMPDIR", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE",
                           "PYTHONUNBUFFERED", "TERM", "USER", "SHELL"}
                extra = [k for k in keys if k not in allowed]
                if extra:
                    rep.finding("fault/env-leak", "high",
                                f"child inherited extra env: {extra[:6]}")
                if "PYTHONPATH" not in keys:
                    rep.finding("fault/env-missing", "high",
                                "child did not receive PYTHONPATH")
            if mode == "cwd":
                if out.strip() and out.strip() != str(ROOT):
                    rep.finding("fault/cwd", "medium",
                                f"child ran in {out.strip()!r}, expected {ROOT}")
            if mode == "orphan" and done.status == "failed":
                rep.note("orphan mode reported failed (acceptable)")
            if mode == "sigkill" and done.status == "done":
                rep.finding("fault/sigkill-missed", "high",
                            "self-SIGKILLed child reported success")
        finally:
            _drop_module(mod)

    # the orphan check has to happen after the group is reaped
    time.sleep(1.5)
    try:
        res = subprocess.run(["pgrep", "-fc", "time.sleep\\(120\\)"],
                             capture_output=True, text=True, timeout=10)
        if int(res.stdout.strip() or 0) > 0:
            rep.finding("fault/orphan-survived", "high",
                        "a grandchild process outlived its task")
    except Exception:
        pass


# --------------------------------------------------------------- part B
def environment_chaos(rep: Reporter, base: str, token: str, tmp: str) -> None:
    # 1. corrupt audit log, then boot a fresh rig
    logs = PKG / "logs"
    logs.mkdir(exist_ok=True)
    audit = logs / "audit.jsonl"
    backup = None
    if audit.exists():
        backup = audit.read_bytes()
    try:
        audit.write_bytes(b"\x00\xff not json at all\n{\"broken\": \n")
        rig = Rig(label="q6-corrupt").start()
        try:
            st, body, _ = rig.get("/api/audit", token=rig.token)
            if st != 200:
                rep.finding("chaos/corrupt-log", "high",
                            f"server with a corrupt audit log answered {st}")
            rep.bump("chaos_cases")
        finally:
            rig.stop()
    finally:
        if backup is not None:
            audit.write_bytes(backup)
        else:
            audit.unlink(missing_ok=True)

    # 2. unwritable log directory
    if logs.exists():
        mode = logs.stat().st_mode
        try:
            os.chmod(logs, 0o500)
            rig = Rig(label="q6-ro").start()
            try:
                st, _, _ = rig.get("/", )
                st2, _, _ = rig.get("/api/audit", token=rig.token)
                if st != 200:
                    rep.finding("chaos/ro-logs", "high",
                                f"page failed with unwritable log dir ({st})")
                if st2 == 0 or st2 >= 500:
                    rep.finding("chaos/ro-logs-api", "medium",
                                f"/api/audit broke with unwritable log dir ({st2})")
                rep.bump("chaos_cases")
            finally:
                rig.stop()
        finally:
            os.chmod(logs, mode)

    # 3. missing web asset
    index = PKG / "web" / "index.html"
    saved = index.read_bytes()
    try:
        index.unlink()
        st, body, headers = request(base + "/")
        rep.bump("chaos_cases")
        if st >= 500 and b"Traceback" in body:
            rep.finding("chaos/missing-asset-traceback", "high",
                        "missing index.html leaked a traceback")
        elif st == 0:
            rep.finding("chaos/missing-asset-drop", "high",
                        "server dropped the connection when index.html vanished")
        elif st == 200:
            rep.finding("chaos/missing-asset", "medium",
                        "missing index.html still 200'd (stale cache?)")
    finally:
        index.write_bytes(saved)

    # 4. broken AstraCradle checkout (import explodes)
    broken = os.path.join(tmp, "broken_astra")
    pkg = os.path.join(broken, "astracradle")
    os.makedirs(pkg, exist_ok=True)
    with open(os.path.join(pkg, "__init__.py"), "w") as fh:
        fh.write("raise RuntimeError('simulated broken third-party checkout')\n")
    rig = Rig(astra_dir=broken, label="q6-broken").start()
    try:
        st, body, _ = rig.post("/api/execute",
                              body={"action_id": "astracradle.widget-status"},
                              token=rig.token)
        rep.bump("chaos_cases")
        if st == 0 or st >= 500:
            rep.finding("chaos/broken-module", "high",
                        f"broken checkout caused {st} instead of a task/403")
        else:
            try:
                data = json.loads(body)
            except Exception:
                data = {}
            tid = (data.get("task") or {}).get("id")
            if tid:
                for _ in range(40):
                    st2, b2, _ = rig.get(f"/api/tasks/{tid}", token=rig.token)
                    task = json.loads(b2)["task"]
                    if task["status"] != "running":
                        break
                    time.sleep(0.25)
                if task["status"] == "done":
                    rep.finding("chaos/broken-module-silent", "high",
                                "broken checkout reported success")
                if "Traceback" in (task.get("stderr") or ""):
                    rep.note("broken checkout surfaced stderr (acceptable: "
                             "child-side failure is shown, not hidden)")
        if not rig.ping():
            rep.finding("chaos/broken-module-dead", "critical",
                        "server died from a broken module")
    finally:
        rig.stop()
        shutil.rmtree(broken, ignore_errors=True)

    # 5. hard-kill the server mid-flight, then boot again
    rig = Rig(label="q6-kill").start()
    try:
        import signal
        rig.proc.send_signal(signal.SIGKILL)   # simulate a crash
        rig.proc.wait(timeout=10)
        st, body, _ = request(rig.base + "/", timeout=3)
        if st != 0:
            rep.finding("chaos/kill-not-killed", "medium",
                        "server still answered after SIGKILL")
        rig2 = Rig(port=rig.port, label="q6-kill2").start()
        try:
            st, _, _ = rig2.get("/")
            if st != 200:
                rep.finding("chaos/restart", "high",
                            f"server could not restart on the same port ({st})")
            rep.bump("chaos_cases")
        finally:
            rig2.stop()
    finally:
        try:
            if rig.proc and rig.proc.poll() is None:
                rig.proc.kill()
        except Exception:
            pass


# --------------------------------------------------------------- part C
def control_plane_chaos(rep: Reporter, base: str, token: str) -> None:
    """Toggle a module under a live in-process server (same registry)."""
    import threading

    from scryvane.core import server as srv
    from scryvane.core.registry import REGISTRY

    port = 8800 + uuid.uuid4().int % 60
    httpd = srv.make_server("127.0.0.1", port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    local = f"http://127.0.0.1:{port}"
    try:
        ltok = extract_token(request(local + "/")[1])
        try:
            REGISTRY.set_module_enabled("astracradle", False)
            st, body, _ = request(local + "/api/execute", method="POST",
                                  token=ltok,
                                  body={"action_id": "astracradle.diagnose"})
            rep.bump("chaos_cases")
            if st != 403:
                rep.finding("chaos/disable-midfly", "high",
                            f"disabled module answered {st} (expected 403)")
        except Exception as exc:  # noqa: BLE001
            rep.finding("chaos/disable-raised", "high",
                        f"disabling a module raised {type(exc).__name__}: {exc}")
        finally:
            try:
                REGISTRY.set_module_enabled("astracradle", True)
            except Exception:
                pass

        # a module toggling back must leave the action list healthy
        st, body, _ = request(local + "/api/actions", token=ltok)
        if st != 200:
            rep.finding("chaos/actions-after-toggle", "medium",
                        f"/api/actions answered {st} after a module toggle")
        rep.bump("chaos_cases")
    finally:
        httpd.shutdown()
        httpd.server_close()


def main() -> int:
    base, given_token, _pid = stage_args(sys.argv[1:])
    rep = Reporter("q6-faultinject")
    rig = None
    if base is None:
        rig = Rig(label="q6").start()
        base = rig.base
    token = rig.token if rig else (given_token or fetch_token(base))
    tmp = tempfile.mkdtemp(prefix="scryvane-faults-")
    try:
        child_faults(rep, tmp)
        environment_chaos(rep, base, token, tmp)
        control_plane_chaos(rep, base, token)
        if not alive(base):
            rep.finding("fault/server-dead", "critical",
                        "server did not survive fault injection")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if rig:
            rig.stop()
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
