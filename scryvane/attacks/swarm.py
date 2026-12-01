#!/usr/bin/env python3
"""Scryvane SWARM supervisor (third wave).

Launches every agent in attacks/agents/ CONCURRENTLY against the running
command center, waits for them to finish, aggregates their findings,
health-checks the server before/after, and writes a round report.

Usage:
    python3 scryvane/attacks/swarm.py [http://127.0.0.1:8787]

Exit code: number of findings this round (0 = clean round).
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
AGENTS_DIR = HERE / "agents"
ROUNDS_DIR = HERE / "rounds"
AGENT_TIMEOUT = 300  # seconds per agent


def ping(base: str, timeout: float = 5.0) -> bool:
    try:
        with urllib.request.urlopen(f"{base}/", timeout=timeout) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        # 429/403 etc still prove the server is alive; only 5xx counts as down
        return e.code < 500
    except Exception:
        return False


def main() -> int:
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787"
    agents = sorted(p for p in AGENTS_DIR.glob("a*.py")
                    if p.is_file() and not p.name.startswith("_"))
    if not agents:
        print("swarm: no agents found in", AGENTS_DIR)
        return 1

    ROUNDS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")

    print("=" * 72)
    print(f"SWARM ROUND {stamp} — {len(agents)} agents vs {base}")
    print("=" * 72)

    pre_ok = ping(base)
    print(f"preflight: server {'UP' if pre_ok else 'DOWN'}")
    if not pre_ok:
        print("aborting: target not reachable")
        return 1

    # --- launch all agents concurrently -----------------------------------
    procs = {}
    for agent in agents:
        out_path = ROUNDS_DIR / f"{stamp}-{agent.stem}.out"
        out = open(out_path, "w", encoding="utf-8", errors="replace")
        p = subprocess.Popen(
            [sys.executable, str(agent), base],
            stdout=out, stderr=subprocess.STDOUT, cwd=str(HERE.parent.parent),
        )
        procs[agent] = (p, out, out_path)
        print(f"  launched {agent.name} (pid {p.pid})")

    # --- wait --------------------------------------------------------------
    deadline = time.time() + AGENT_TIMEOUT
    for agent, (p, out, out_path) in procs.items():
        remaining = max(1, deadline - time.time())
        try:
            p.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            print(f"  TIMEOUT {agent.name} — killed")
        out.close()

    # --- collect -----------------------------------------------------------
    all_findings = []
    crashes = []
    for agent, (p, out, out_path) in procs.items():
        # agents exit 1 when they HAVE findings (by design) — a real crash
        # is a nonzero exit WITHOUT the SWARM_RESULT completion marker
        text = out_path.read_text(encoding="utf-8", errors="replace")
        completed = "SWARM_RESULT" in text
        if p.returncode is not None and p.returncode < 0:
            crashes.append(f"{agent.name}: killed by signal {-p.returncode}")
        elif p.returncode != 0 and not completed:
            crashes.append(
                f"{agent.name}: exit {p.returncode}\n  {text[-500:]}")
        # findings come from the SWARM_RESULT line agents print on stdout
        for line in text.splitlines():
            if not line.startswith("SWARM_RESULT "):
                continue
            try:
                rec = json.loads(line[len("SWARM_RESULT "):])
            except json.JSONDecodeError:
                continue
            for f in rec.get("findings", []):
                f["agent"] = rec.get("agent", agent.stem)
                all_findings.append(f)
        # legacy fallback: some agents may also write .findings files
        f_path = out_path.with_suffix(".findings")
        if f_path.exists():
            for line in f_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not any(f is rec for f in all_findings):
                    rec["agent"] = agent.stem
                    all_findings.append(rec)

    post_ok = ping(base)

    # --- report ------------------------------------------------------------
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_findings.sort(key=lambda f: (sev_rank.get(f.get("severity"), 9),
                                     f.get("agent", "")))

    print()
    print("=" * 72)
    sev_counts = Counter(f.get("severity", "?") for f in all_findings)
    print(f"RESULT: {len(all_findings)} findings  "
          f"(critical={sev_counts.get('critical', 0)} "
          f"high={sev_counts.get('high', 0)} "
          f"medium={sev_counts.get('medium', 0)} "
          f"low={sev_counts.get('low', 0)})")
    print(f"server post-round: {'UP' if post_ok else 'DOWN — CRASH'}")
    if crashes:
        print(f"AGENT CRASHES ({len(crashes)}):")
        for c in crashes:
            print("  " + c)
    print("-" * 72)
    for f in all_findings:
        print(f"  [{f.get('severity', '?').upper():8}] {f.get('agent')}: "
              f"{f.get('check')} — {f.get('detail')}")
    print("=" * 72)

    # --- persist -----------------------------------------------------------
    report = {
        "stamp": stamp,
        "base": base,
        "agents": [a.name for a in agents],
        "server_pre": pre_ok,
        "server_post": post_ok,
        "agent_crashes": crashes,
        "findings": all_findings,
    }
    rpath = ROUNDS_DIR / f"{stamp}-report.json"
    rpath.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"report: {rpath}")

    if not post_ok:
        return 99  # server died — highest priority
    return len(all_findings)


if __name__ == "__main__":
    sys.exit(main())
