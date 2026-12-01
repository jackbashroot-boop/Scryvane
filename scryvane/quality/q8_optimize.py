"""Q8 — OPTIMIZE & PRUNE.

Runs last. Two jobs:

  1. MEASURE the program against hard budgets: cold-start time, idle RSS,
     page/API latency, idle CPU, and per-request cost under a light loop.
  2. FIND what is not needed: unused imports, functions nobody references,
     stray debug prints, leftover backups from mutation runs, dead assets.

Anything over budget is a finding. Prune candidates are listed in
`quality/PRUNE_REPORT.md` so the cleanup is a reviewable step, not a guess.

Run:  python3 scryvane/quality/q8_optimize.py [--url URL] [--pid PID]
"""

from __future__ import annotations

import ast
import os
import re
import sys
from pathlib import Path
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    PKG, ROOT, Reporter, Rig, extract_token, request,
)

BUDGET = {
    "startup_s": 3.0,
    "idle_rss_mb": 140.0,
    "page_p50_ms": 80.0,
    "api_p50_ms": 40.0,
    "idle_cpu_pct": 10.0,
}

SOURCE_DIRS = ["core", "modules"]
IGNORE_IMPORTS = {"annotations"}


def measure_startup(rep: Reporter) -> None:
    t0 = time.time()
    rig = Rig(label="q8-startup").start()
    try:
        startup = time.time() - t0
        rep.bump("startup_samples")
        rep.note(f"cold start: {startup * 1000:.0f} ms")
        if startup > BUDGET["startup_s"]:
            rep.finding("perf/startup", "medium",
                        f"cold start {startup:.2f}s > {BUDGET['startup_s']}s budget")

        time.sleep(1.0)
        rss = rig.rss_mb()
        rep.note(f"idle RSS: {rss:.1f} MB, threads {rig.threads()}, fds {rig.fds()}")
        if rss > BUDGET["idle_rss_mb"]:
            rep.finding("perf/idle-rss", "medium",
                        f"idle RSS {rss:.0f} MB > {BUDGET['idle_rss_mb']:.0f} MB")

        cpu0 = rig.cpu_ticks()
        time.sleep(3.0)
        cpu1 = rig.cpu_ticks()
        if cpu0 >= 0 and cpu1 >= 0:
            pct = ((cpu1 - cpu0) / os.sysconf("SC_CLK_TCK")) / 3.0 * 100
            rep.note(f"idle CPU: {pct:.1f}% of one core")
            if pct > BUDGET["idle_cpu_pct"]:
                rep.finding("perf/idle-cpu", "medium",
                            f"idle CPU {pct:.1f}% > {BUDGET['idle_cpu_pct']}%")
    finally:


        rig.stop()


def measure_latency(rep: Reporter, base: str, token: str) -> None:
    def sample(fn, n=40):
        vals = []
        for _ in range(n):
            t0 = time.perf_counter()
            fn()
            vals.append((time.perf_counter() - t0) * 1000)
        vals.sort()
        return vals[len(vals) // 2], vals[int(len(vals) * 0.95)]

    page_p50, page_p95 = sample(lambda: request(base + "/"))
    api_p50, api_p95 = sample(lambda: request(base + "/api/status", token=token))
    rep.note(f"page p50 {page_p50:.0f}ms / p95 {page_p95:.0f}ms · "
             f"api p50 {api_p50:.0f}ms / p95 {api_p95:.0f}ms")
    if page_p50 > BUDGET["page_p50_ms"]:
        rep.finding("perf/page-latency", "low",
                    f"page p50 {page_p50:.0f}ms > {BUDGET['page_p50_ms']:.0f}ms")
    if api_p50 > BUDGET["api_p50_ms"]:
        rep.finding("perf/api-latency", "low",
                    f"api p50 {api_p50:.0f}ms > {BUDGET['api_p50_ms']:.0f}ms")

    # asset weight: the UI must stay light (4K art is lazy-loaded, never inlined)
    # first-paint payload exactly as a browser fetches it (gzip negotiated)
    total = 0
    for asset in ("/", "/style.css", "/app.js", "/favicon.svg"):
        st, body, _ = request(base + asset,
                              headers={"Accept-Encoding": "gzip, deflate"})
        if st == 200:
            total += len(body)
    rep.note(f"first-paint payload (gzip): {total / 1024:.0f} KB")
    if total > 120 * 1024:
        rep.finding("perf/payload", "low",
                    f"first-paint payload {total / 1024:.0f} KB is heavy")

    # 4K art must be served from cache (a disk read per load is the old bug)
    art = ("/art/scryvane-hero-4k.png", "/art/scryvane-emblem-4k.png")
    for path in art:
        for _ in range(2):
            request(base + path)
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            st, body, _ = request(base + path, timeout=30)
            samples.append((time.perf_counter() - t0) * 1000)
        p50 = sorted(samples)[1]
        rep.note(f"{path} p50 {p50:.0f}ms ({st})")
        if p50 > 250:
            rep.finding("perf/art-latency", "low",
                        f"{path} served in {p50:.0f}ms")
        time.sleep(1.0)


def _module_files():
    for d in SOURCE_DIRS:
        for p in sorted((PKG / d).glob("*.py")):
            yield p


class _PrintFinder(ast.NodeVisitor):
    """Find print() calls that live in library code (not inside main())."""

    def __init__(self) -> None:
        self.stack: list[str] = []
        self.hits: list[int] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # noqa: N815

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        fn = node.func
        if isinstance(fn, ast.Name) and fn.id == "print":
            if not (self.stack and self.stack[-1] == "main"):
                self.hits.append(node.lineno)
        self.generic_visit(node)


def scan_source(rep: Reporter) -> list[str]:
    prunes: list[str] = []
    package_text = "\n".join(p.read_text(encoding="utf-8")
                             for p in PKG.rglob("*.py"))
    for path in _module_files():
        src = path.read_text(encoding="utf-8")
        rel = path.relative_to(PKG)
        try:
            tree = ast.parse(src)
        except SyntaxError as exc:
            rep.finding("opt/syntax", "critical", f"{rel}: {exc}")
            continue

        imported: dict[str, int] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    imported[(a.asname or a.name.split(".")[0])] = node.lineno
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    if a.name == "*" or a.name in IGNORE_IMPORTS:
                        continue
                    imported[(a.asname or a.name)] = node.lineno

        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        used |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        used |= {n.value for n in ast.walk(tree)
                 if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        body_lines = [line for line in src.splitlines()
                      if not line.lstrip().startswith(("import ", "from "))]
        body = "\n".join(body_lines)
        for name, line in sorted(imported.items()):
            if name in used:
                continue
            if re.search(rf"\b{re.escape(name)}\b", body):
                continue
            prunes.append(f"{rel}:{line} unused import `{name}`")

        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("__"):
                if node.name == "main":
                    continue
                hits = len(re.findall(rf"\b{re.escape(node.name)}\b",
                                      package_text))
                if hits <= 1:
                    prunes.append(
                        f"{rel}:{node.lineno} unreferenced function `{node.name}`")

        finder = _PrintFinder()
        finder.visit(tree)
        for lineno in finder.hits:
            prunes.append(f"{rel}:{lineno} stray print() in a library path")

        if rel.name == "__init__.py" and not src.strip():
            continue

    for junk in list(PKG.rglob("*.bak")) + list(PKG.rglob("*.orig")) + \
            list(PKG.rglob("*.rej")):
        prunes.append(f"{junk.relative_to(PKG)} leftover backup file")

    if prunes:
        rep.finding("opt/prune-candidates", "low",
                    f"{len(prunes)} prune candidates — see PRUNE_REPORT.md")
    rep.note(f"prune candidates: {len(prunes)}")
    return prunes


def main() -> int:
    args = sys.argv[1:]
    base = None
    pid = None
    for i, a in enumerate(args):
        if a == "--url":
            base = args[i + 1]
        elif a == "--pid":
            pid = int(args[i + 1])
    rep = Reporter("q8-optimize")
    prunes = scan_source(rep)
    try:
        (PKG / "quality" / "PRUNE_REPORT.md").write_text(
            "# Prune candidates\n\n" + (
                "\n".join(f"- {p}" for p in prunes) if prunes else
                "Nothing to prune — every import and function is referenced.\n"),
            encoding="utf-8")
    except Exception:
        pass

    rig = None
    if base is None:
        # measure_startup spins its own rig; reuse one for latency after it
        measure_startup(rep)
        rig = Rig(label="q8").start()
        base = rig.base
    token = rig.token if rig else extract_token(request(base + "/")[1])
    try:
        measure_latency(rep, base, token)
    finally:
        if rig:
            rig.stop()
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
