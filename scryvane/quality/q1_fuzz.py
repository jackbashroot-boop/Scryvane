"""Q1 — FUZZING.

Three fuzz surfaces, no assertions about *what* the answer is, only that the
program never breaks and never accepts nonsense:

  1. in-process parser fuzz   (parse_and_run must never raise, never "ok" garbage)
  2. in-process validator fuzz (only SecurityError may escape a validator)
  3. live HTTP fuzz            (no 5xx, no hang, no HTML-typed API replies,
                                server alive afterwards)

Run:  python3 scryvane/quality/q1_fuzz.py [--url URL] [--pid PID] [--rounds N]
"""

from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    alive, fetch_token, stage_args,
    INTERESTING, BYTE_SOUP, Reporter, Rig, random_command, random_text,
    request, severity_of,
)


def fuzz_parser(rep: Reporter, rng: random.Random, rounds: int) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from scryvane.core.commands import CommandContext, parse_and_run

    calls: list[str] = []

    def _run(action_id: str, args: dict) -> str:
        calls.append(action_id)
        # refuse nothing here: the parser's job is validation, and a real
        # spawn would be slow. Record and return a fake task id.
        return "faketask123"

    ctx = CommandContext(
        status=lambda: {"ok": True},
        modules=lambda: [],
        actions=lambda module=None: [],
        run=_run,
        tasks=lambda: [],
        cancel=lambda tid: False,
        audit=lambda: [],
    )

    for i in range(rounds):
        calls.clear()
        raw = random_command(rng)
        try:
            res = parse_and_run(raw, ctx)
        except BaseException as exc:  # noqa: BLE001 - any escape is a defect
            rep.finding("fuzz/parser-raise", "critical",
                        f"parse_and_run({raw[:60]!r}) raised "
                        f"{type(exc).__name__}: {exc}")
            continue
        rep.bump("parser_cases")
        if not hasattr(res, "ok"):
            rep.finding("fuzz/parser-contract", "critical",
                        f"parser returned {type(res)!r} for {raw[:50]!r}")
            continue
        # a rejected command must not have side effects
        if not res.ok and calls:
            rep.finding("fuzz/parser-side-effect", "high",
                        f"rejected command {raw[:50]!r} still called run("
                        f"{calls[-1]!r})")
            calls.clear()
        # lines must be strings (they get JSON-encoded into the UI)
        for line in getattr(res, "lines", []) or []:
            if not isinstance(line, str):
                rep.finding("fuzz/parser-lines", "medium",
                            f"non-str line {type(line)!r} for {raw[:40]!r}")
                break
        # internal NUL/ANSI must not survive into the rendered lines
        joined = "\n".join(getattr(res, "lines", []) or [])
        if "\x00" in joined or "\x1b[" in joined:
            rep.finding("fuzz/parser-control", "medium",
                        f"control bytes survived {raw[:40]!r}")


def fuzz_validators(rep: Reporter, rng: random.Random, rounds: int) -> None:
    from scryvane.core.security import (
        SecurityError, sanitize_text, validate_argv_token, validate_identifier,
        validate_keyword,
    )

    checks = [
        ("identifier", lambda v: validate_identifier(v)),
        ("argv", lambda v: validate_argv_token(v)),
        ("keyword", lambda v: validate_keyword(v)),
        ("text", lambda v: sanitize_text(v)),
    ]
    pool = list(INTERESTING) + [bytes(b).decode("latin-1") for b in BYTE_SOUP]
    for name, fn in checks:
        for _ in range(rounds):
            val = rng.choice(pool) if rng.random() < 0.7 else random_text(rng)
            try:
                out = fn(val)
            except SecurityError:
                rep.bump(f"validator_{name}_rejected")
                continue
            except BaseException as exc:  # noqa: BLE001
                rep.finding("fuzz/validator-raise", "critical",
                            f"{name} validator raised "
                            f"{type(exc).__name__} on {val[:40]!r}: {exc}")
                continue
            rep.bump(f"validator_{name}_accepted")
            if not isinstance(out, str):
                rep.finding("fuzz/validator-type", "high",
                            f"{name} returned {type(out)!r}")
            elif "\x00" in out:
                rep.finding("fuzz/validator-nul", "high",
                            f"{name} passed a NUL through: {out[:40]!r}")
            elif name == "identifier" and (out != out.lower() or " " in out):
                rep.finding("fuzz/validator-shape", "high",
                            f"identifier accepted {out[:40]!r}")


def fuzz_http(rep: Reporter, base: str, token: str, rng: random.Random,
              rounds: int) -> None:
    paths = ["/", "/index.html", "/api/status", "/api/tasks", "/api/audit",
             "/api/modules", "/api/actions", "/api/feeds", "/app.js",
             "/style.css", "/favicon.svg", "/api/cancel", "/api/execute",
             "/api/command", "/api/tasks/abc", "/art/scryvane-hero-4k.png"]
    methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE",
               "HEAD", "CONNECT", "PROPFIND", "get", "PoSt"]

    for _ in range(rounds):
        roll = rng.random()
        if roll < 0.45:
            path = rng.choice(paths) + rng.choice(
                ["", "/../" + random_text(rng, 6), "?" + random_text(rng, 12),
                 "//" + random_text(rng, 5), "%2e%2e%2f", "\x00", " " * 3])
            method = rng.choice(methods)
            body = {"command": random_command(rng)} if method.upper() == "POST" else None
        elif roll < 0.75:
            path = "/api/command"
            method = "POST"
            body = rng.choice([
                {"command": random_command(rng)},
                {"command": rng.choice(INTERESTING)},
                {"command": None},
                {"command": [random_text(rng, 5)]},
                {"command": random_text(rng, rng.choice([0, 1, 7, 512, 513, 5000]))},
                {"command": "run " + random_text(rng, 30)},
                {"action_id": random_text(rng, 20)},
                {"action_id": "astracradle.diagnose",
                 "args": {random_text(rng, 5): random_text(rng, 5)}},
                {"command": "help " + rng.choice(INTERESTING)},
            ])
        else:
            path = rng.choice(["/api/execute", "/api/cancel", "/api/status"])
            method = "POST" if path != "/api/status" else "GET"
            body = {"action_id": rng.choice(
                        ["astracradle.diagnose", "astracradle.nope", "",
                         "../../x", "astracradle.version"]),
                    "task_id": random_text(rng, 12)}
        use_token = token if rng.random() < 0.85 else rng.choice(
            ["", "bad", token[:-1] if token else "", token + "x"])
        t0 = time.time()
        status, payload, headers = request(
            base + path, method=method, body=body, token=use_token, timeout=12)
        elapsed = time.time() - t0
        rep.bump("http_cases")
        sev = severity_of(status=status, transport_detail=payload)
        if sev:
            rep.finding("fuzz/http-broke", sev,
                        f"{method} {path[:70]} → {status} {payload[:120]!r}")
            continue
        if elapsed > 10:
            rep.finding("fuzz/http-slow", "high",
                        f"{method} {path[:60]} took {elapsed:.1f}s")
        ctype = headers.get("Content-Type", "")
        if path.startswith("/api/") and status != 401 and "html" in ctype.lower():
            rep.finding("fuzz/api-html", "high",
                        f"{path} answered {ctype} — API must stay JSON")
        if b"<script>alert(1)</script>" in payload and "html" in ctype.lower():
            rep.finding("fuzz/reflected-html", "critical",
                        f"{path} reflected a script tag as HTML")

    # raw byte soup at the wire level
    for blob in BYTE_SOUP:
        try:
            import socket
            host, port = base.split("//", 1)[1].split(":")
            s = socket.create_connection((host, int(port)), timeout=6)
            s.sendall(blob + b"\r\nConnection: close\r\n\r\n")
            s.settimeout(3)
            try:
                s.recv(2048)
            except Exception:
                pass
            s.close()
        except Exception as exc:  # noqa: BLE001
            rep.finding("fuzz/wire-exc", "high",
                        f"raw probe {blob[:12]!r} raised {type(exc).__name__}")
        rep.bump("wire_cases")


def main() -> int:
    argv = sys.argv[1:]
    base, given_token, _pid = stage_args(argv)
    rounds = int(argv[argv.index("--rounds") + 1]) if "--rounds" in argv else 140
    rep = Reporter("q1-fuzz")
    rng = random.Random()
    rig = None
    if base is None:
        rig = Rig(label="q1").start()
        base = rig.base
    token = rig.token if rig else (given_token or fetch_token(base))
    if not token:
        print("QA_RESULT " + json.dumps({"stage": rep.stage, "findings": [],
              "notes": ["no session token — server unreachable"],
              "counters": {}, "elapsed_s": 0}), flush=True)
        return 0
    try:
        fuzz_parser(rep, rng, rounds)
        fuzz_validators(rep, rng, rounds)
        fuzz_http(rep, base, token, rng, rounds)
        if not alive(base):
            rep.finding("fuzz/server-dead", "critical",
                        "server did not survive the fuzz round")
    finally:
        if rig:
            rig.stop()
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
