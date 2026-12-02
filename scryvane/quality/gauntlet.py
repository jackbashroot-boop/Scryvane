"""Scryvane gauntlet — the standing test routine.

Every build, every change, one command:

    python3 scryvane/quality/gauntlet.py             # normal round
    python3 scryvane/quality/gauntlet.py --quick     # fast pre-commit round
    python3 scryvane/quality/gauntlet.py --long      # overnight soak round

It runs ALL of the techniques the operator asked for, in a RANDOMIZED order
(seed printed so a failure is reproducible), against one dedicated server:

    1  unit + integration suite          (181 cases)
    2  fuzzing                q1         random/malformed input storms
    3  boundary/edge          q2         limits, off-by-one, unicode, wire
    4  negative testing       q3         wrong types/methods/auth carriers
    5  stress                 q4         concurrency, bursts, sustained load
    6  soak/endurance         q5         leak detection over minutes
    7  fault injection        q6         crashing/hanging/lying children, chaos
    8  mutation testing       q7         break the code, prove tests notice
    9  optimize & prune       q8         budgets + prune candidates
   10  attack suite           57 vectors
   11  AI swarm              11 concurrent agents
   12  stack matrix            4 deployments (alone, +Astra, +TraceGlass, +both)

Exit code = total findings (0 = clean). Findings are written to
`quality/reports/<stamp>.json` and summarised in `quality/GAUNTLET_REPORT.md`.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    PKG, ROOT, Rig, fetch_token, request,
)

REPORTS = PKG / "quality" / "reports"


def find_astra_dir() -> str | None:
    """Locate an AstraCradle checkout using the shared resolver."""
    from scryvane.core.astra_path import find

    return find()


def _vector_label() -> str:
    """Say how many vectors this really is, rather than a stale number."""
    try:
        from scryvane.attacks.attack_suite import EXPECTED_VECTORS
        return f"attack vectors ({EXPECTED_VECTORS})"
    except Exception:
        return "attack vectors"


class Stage:
    def __init__(self, key: str, label: str, kind: str, cmd: list[str],
                 needs_rig: bool = False, timeout: float = 900.0) -> None:
        self.key = key
        self.label = label
        self.kind = kind          # "unit" | "qa" | "attack" | "swarm"
        self.cmd = cmd
        self.needs_rig = needs_rig
        self.timeout = timeout
        self.findings: list[dict] = []
        self.notes: list[str] = []
        self.counters: dict = {}
        self.rc = 0
        self.elapsed = 0.0
        self.output = ""

    def as_dict(self) -> dict:
        return {
            "key": self.key, "label": self.label, "kind": self.kind,
            "rc": self.rc, "elapsed_s": round(self.elapsed, 1),
            "findings": self.findings, "notes": self.notes,
            "counters": self.counters,
        }


def build_stages(quick: bool, long: bool) -> list[Stage]:
    py = sys.executable
    soak = 240 if long else (30 if quick else 90)
    rounds = 60 if quick else 140
    return [
        Stage("unit", "unit + integration suite", "unit",
              [py, "-m", "unittest", "discover", "-s", "scryvane/tests", "-t", "."],
              timeout=600),
        Stage("q1-fuzz", "fuzzing", "qa",
              [py, "scryvane/quality/q1_fuzz.py", "--rounds", str(rounds)],
              needs_rig=True, timeout=600),
        Stage("q2-boundary", "boundary / edge cases", "qa",
              [py, "scryvane/quality/q2_boundary.py"], needs_rig=True),
        Stage("q3-negative", "negative testing", "qa",
              [py, "scryvane/quality/q3_negative.py"], needs_rig=True),
        Stage("q4-stress", "stress", "qa",
              [py, "scryvane/quality/q4_stress.py"], needs_rig=True, timeout=600),
        Stage("q5-soak", "soak / endurance", "qa",
              [py, "scryvane/quality/q5_soak.py", "--seconds", str(soak)],
              needs_rig=True, timeout=soak + 300),
        Stage("q6-faultinject", "fault injection / chaos", "qa",
              [py, "scryvane/quality/q6_faultinject.py"], needs_rig=True,
              timeout=600),
        Stage("q7-mutation", "mutation testing", "qa",
              [py, "scryvane/quality/q7_mutation.py"], timeout=1200),
        Stage("q8-optimize", "optimize & prune", "qa",
              [py, "scryvane/quality/q8_optimize.py"], needs_rig=True,
              timeout=600),
        Stage("q9-stack", "stack matrix (4 deployments)", "qa",
              [py, "scryvane/quality/q9_stack.py"], timeout=900),
        Stage("attack-suite", _vector_label(), "attack",
              [py, "scryvane/attacks/attack_suite.py", "{url}"],
              needs_rig=True, timeout=600),
        Stage("swarm", "AI swarm (11 agents)", "swarm",
              [py, "scryvane/attacks/swarm.py", "{url}"],
              needs_rig=True, timeout=900),
    ]


def parse_qa(stdout: str) -> tuple[list[dict], list[str], dict]:
    for line in reversed(stdout.splitlines()):
        if line.startswith("QA_RESULT "):
            try:
                data = json.loads(line[len("QA_RESULT "):])
            except json.JSONDecodeError:
                continue
            return (data.get("findings", []), data.get("notes", []),
                    data.get("counters", {}))
    return [], [], {}


def run_stage(stage: Stage, url: str, token: str, pid: int | None,
              quiet: bool) -> None:
    cmd = [c.replace("{url}", url) for c in stage.cmd]
    if stage.needs_rig and stage.key.startswith(("q1", "q2", "q3", "q4",
                                                 "q5", "q6", "q8")):
        cmd += ["--url", url, "--token", token]
        if pid and stage.key in ("q4-stress", "q5-soak", "q8-optimize"):
            cmd += ["--pid", str(pid)]
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True,
                              text=True, timeout=stage.timeout)
        out = proc.stdout + proc.stderr
        stage.rc = proc.returncode
        stage.output = out[-6000:]
    except subprocess.TimeoutExpired as exc:
        stage.rc = 124
        stage.elapsed = time.time() - t0
        stage.output = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        stage.findings.append({
            "stage": stage.key, "id": "gauntlet/stage-timeout",
            "severity": "critical",
            "detail": f"{stage.label} exceeded {stage.timeout:.0f}s",
        })
        return
    stage.elapsed = time.time() - t0

    if stage.kind == "unit":
        stage.rc = proc.returncode
        tail = stage.output.strip().splitlines()[-3:]
        stage.notes.append(" ".join(tail))
        if proc.returncode != 0:
            stage.findings.append({
                "stage": stage.key, "id": "gauntlet/unit-failed",
                "severity": "critical", "detail": " | ".join(tail)[:400],
            })
    elif stage.kind == "qa":
        findings, notes, counters = parse_qa(stage.output)
        stage.findings.extend(findings)
        stage.notes.extend(notes)
        stage.counters = counters
        if not findings and "QA_RESULT" not in stage.output:
            stage.findings.append({
                "stage": stage.key, "id": "gauntlet/no-result",
                "severity": "critical",
                "detail": f"{stage.label} produced no QA_RESULT (rc={proc.returncode}) "
                          f"{stage.output[-300:]}",
            })
    elif stage.kind == "attack":
        stage.notes.append(next((ln.strip() for ln in stage.output.splitlines()
                                 if ln.startswith("RESULT:")), "no RESULT line"))
        if proc.returncode != 0:
            stage.findings.append({
                "stage": stage.key, "id": "gauntlet/attack-failed",
                "severity": "critical", "detail": stage.notes[-1][:300],
            })
    elif stage.kind == "swarm":
        line = next((ln.strip() for ln in stage.output.splitlines()
                     if "RESULT:" in ln), "no RESULT line")
        stage.notes.append(line)
        if proc.returncode == 99:
            stage.findings.append({
                "stage": stage.key, "id": "gauntlet/swarm-down",
                "severity": "critical", "detail": "server was down for the swarm",
            })
        elif "SWARM_RESULT" not in stage.output and "RESULT:" not in stage.output:
            stage.findings.append({
                "stage": stage.key, "id": "gauntlet/swarm-crash",
                "severity": "high", "detail": stage.output[-400:],
            })
        elif proc.returncode > 0:
            # the supervisor's exit code IS its finding count
            for line in stage.output.splitlines():
                if line.strip().startswith("["):
                    stage.findings.append({
                        "stage": stage.key, "id": "swarm/finding",
                        "severity": "medium", "detail": line.strip()[:200],
                    })


SEV_ICON = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW"}


def write_report(results: list[Stage], seed: int, order: list[str],
                 started: str, total_findings: int,
                 rig_note: str) -> Path:
    REPORTS.mkdir(parents=True, exist_ok=True)
    stamp = started.replace(":", "").replace("-", "").replace(" ", "-")
    json_path = REPORTS / f"{stamp}-gauntlet.json"
    payload = {
        "started": started,
        "seed": seed,
        "order": order,
        "rig": rig_note,
        "total_findings": total_findings,
        "stages": [r.as_dict() for r in results],
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        "# Scryvane Gauntlet Report",
        "",
        f"**Round:** {started}  ·  **seed:** `{seed}`  ·  "
        f"**findings:** **{total_findings}**",
        f"**Rig:** {rig_note}",
        "",
        "## Stage order (randomized)",
        "",
        " → ".join(order),
        "",
        "## Results",
        "",
        "| # | Stage | Technique | Time | Findings | Result |",
        "|---|-------|-----------|------|----------|--------|",
    ]
    for i, r in enumerate(results, 1):
        verdict = "clean" if not r.findings else f"**{len(r.findings)} finding(s)**"
        lines.append(f"| {i} | {r.label} | {r.kind} | {r.elapsed:.1f}s | "
                     f"{len(r.findings)} | {verdict} |")
    lines.append("")
    if total_findings:
        lines += ["## Findings", ""]
        for r in results:
            for f in r.findings:
                lines.append(f"- **{SEV_ICON.get(f.get('severity'), f.get('severity'))}** "
                             f"`{r.key}` · {f.get('id')} — {f.get('detail', '')[:300]}")
        lines.append("")
    else:
        lines += ["**No findings.** Every technique came back clean.", ""]
    lines += ["## Notes", ""]
    for r in results:
        for n in r.notes:
            lines.append(f"- `{r.key}`: {n}")
    lines.append("")
    md_path = PKG / "quality" / "GAUNTLET_REPORT.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path


def main() -> int:
    argv = sys.argv[1:]
    quick = "--quick" in argv
    long = "--long" in argv
    seed_arg = None
    for i, a in enumerate(argv):
        if a == "--seed":
            seed_arg = int(argv[i + 1])

    seed = seed_arg if seed_arg is not None else random.randrange(1, 99999)
    rng = random.Random(seed)
    stages = build_stages(quick, long)
    rng.shuffle(stages)                 # randomized order, every round

    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("=" * 74)
    print(f"SCRYVANE GAUNTLET — {started}   seed={seed}"
          f"{'  (quick)' if quick else ''}{'  (long)' if long else ''}")
    print("=" * 74)
    print("order: " + " → ".join(s.key for s in stages))
    print()

    astra = find_astra_dir()
    rig = Rig(label="gauntlet", astra_dir=astra)
    rig.start()
    if not astra:
        print("note: AstraCradle checkout not found — running standalone "
              "(module-dependent vectors and mutants will be reported as "
              "skipped, not failed)\n")
    rig_note = (f"dedicated server on :{rig.port} "
                f"({'AstraCradle: ' + astra if astra else 'standalone'})")
    results: list[Stage] = []
    try:
        for idx, stage in enumerate(stages, 1):
            if not rig.ping():
                print("  ! rig died — restarting")
                rig.stop()
                rig = Rig(label="gauntlet")
                rig.start()
            print(f"[{idx}/{len(stages)}] {stage.label} … ", end="", flush=True)
            fresh = fetch_token(rig.base) or rig.token
            rig.token = fresh
            run_stage(stage, rig.base, fresh, rig.pid, quiet=False)
            results.append(stage)
            status = "clean" if not stage.findings else f"{len(stage.findings)} finding(s)"
            print(f"{stage.elapsed:.1f}s — {status}")
            for f in stage.findings:
                print(f"     [{SEV_ICON.get(f.get('severity'), '?'):4}] "
                      f"{f.get('id')}: {str(f.get('detail'))[:150]}")
    finally:
        rig.stop()

    total = sum(len(r.findings) for r in results)
    path = write_report(results, seed, [s.key for s in stages], started, total,
                        rig_note)
    print()
    print("=" * 74)
    print(f"GAUNTLET RESULT: {total} finding(s)")
    print(f"report: {path}")
    print(f"summary: {PKG / 'quality' / 'GAUNTLET_REPORT.md'}")
    print("=" * 74)
    return total


if __name__ == "__main__":
    sys.exit(main())
