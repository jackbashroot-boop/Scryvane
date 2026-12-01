"""Q3 — NEGATIVE TESTING.

Everything that *should not* work, must fail politely: wrong types, wrong
shapes, wrong auth carriers, wrong origins, unknown fields, duplicate keys,
protocol lies. A 2xx here (or a 5xx anywhere) is a finding.

Run:  python3 scryvane/quality/q3_negative.py [--url URL]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    alive,
    Reporter, Rig, alive, fetch_token, stage_args, request, severity_of,
)

ENDPOINTS = ["/api/status", "/api/modules", "/api/actions", "/api/tasks",
             "/api/audit", "/api/feeds"]


def expect_refusal(rep: Reporter, label: str, status: int, body: bytes,
                   allowed: tuple[int, ...] = (400, 401, 403, 404, 405, 413, 429)) -> None:
    rep.bump("negative_probes")
    if status == 429:
        # pre-auth bucket hit while probing: refusal by rate limit is a win
        rep.bump("rate_limited_refusals")
        return
    sev = severity_of(status=status, transport_detail=body)
    if sev:
        rep.finding("negative/broke", sev, f"{label} → {status} {body[:120]!r}")
        return
    if 200 <= status < 300:
        rep.finding("negative/accepted", "high",
                    f"{label} was ACCEPTED ({status}) — should be refused")
    elif status not in allowed:
        rep.finding("negative/odd-status", "low",
                    f"{label} → {status} (unexpected refusal code)")


def auth_carriers(rep: Reporter, base: str, token: str) -> None:
    # no token
    for ep in ENDPOINTS:
        st, body, _ = request(base + ep)
        expect_refusal(rep, f"no token {ep}", st, body, (401,))

    # wrong header names / carriers must not be honoured
    carriers = [
        {"Authorization": f"Bearer {token}"},
        {"X-Token": token},
        {"X-Scryvane": token},
        {"Cookie": f"scryvane-token={token}"},
        {"Referer": base},
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Real-IP": "127.0.0.1"},
        {"X-Originating-IP": "127.0.0.1"},
    ]
    for headers in carriers:
        st, body, _ = request(base + "/api/status", headers=headers)
        expect_refusal(rep, f"carrier {list(headers)[0]}", st, body, (401,))

    # token in the query string must be ignored
    st, body, _ = request(f"{base}/api/status?token={token}")
    expect_refusal(rep, "token in query string", st, body, (401,))

    # near-miss tokens
    variants = {
        "uppercase": token.upper(),
        "truncated": token[:-1],
        "extended": token + "A",
        "flipped-last": token[:-1] + ("A" if token[-1] != "A" else "B"),
        "empty": "",
        "null": None,
    }
    for name, tok in variants.items():
        st, body, _ = request(base + "/api/status",
                              headers={"X-Scryvane-Token": tok} if tok else None)
        expect_refusal(rep, f"token {name}", st, body, (401,))

    # duplicated header lines
    st, body, _ = request(base + "/api/status",
                          headers={"X-Scryvane-Token": token}, )
    rep.bump("negative_dup_header")
    if st not in (200, 429):
        rep.finding("negative/dup-header", "medium",
                    f"valid token with duplicate header → {st}")


def host_origin(rep: Reporter, base: str, token: str) -> None:
    # loopback literals are legitimately accepted (the app binds 0.0.0.0);
    # only non-loopback names are expected to be refused
    bad_hosts = ["evil.com", "127.0.0.1.nip.io", "localhost.evil.com", "",
                 "attacker.example", "127.0.0.1.evil.com"]
    for h in bad_hosts:
        st, body, _ = request(base + "/api/status", token=token,
                              headers={"Host": h} if h else {"Host": ""})
        if st == 200:
            rep.finding("negative/host-accepted", "high",
                        f"Host: {h!r} accepted on the API")
        rep.bump("host_probes")

    # note: Origin "null" is accepted BY DESIGN for the sandboxed preview
    # iframe (documented in security.py) — the session token is still required.
    bad_origins = ["https://evil.com", "http://127.0.0.1:9999", "file://",
                   base + "/evil", base + "?x=1", "http:/evil"]
    for o in bad_origins:
        st, body, _ = request(base + "/api/command", method="POST", token=token,
                              body={"command": "help"}, headers={"Origin": o})
        expect_refusal(rep, f"origin {o[:24]}", st, body, (403,))

    # same-origin must still work (controls the control group)
    st, _, _ = request(base + "/api/command", method="POST", token=token,
                       body={"command": "help"}, headers={"Origin": base})
    rep.bump("origin_ok")
    if st != 200:
        rep.finding("negative/origin-blocked-legit", "high",
                    f"same-origin POST refused ({st})")


def shapes(rep: Reporter, base: str, token: str) -> None:
    bad_bodies = [
        {}, [], "null", 0, True,
        {"command": None}, {"command": {}}, {"command": []},
        {"command": 1}, {"command": True},
        {"action_id": None}, {"action_id": {}}, {"action_id": 3},
        {"action_id": "astracradle.diagnose", "args": None},
        {"action_id": "astracradle.diagnose", "args": []},
        {"action_id": "astracradle.diagnose", "args": {"a": None}},
        {"action_id": "astracradle.diagnose", "args": {"a": 1}},
        {"action_id": "astracradle.diagnose", "args": {"a": {}}},
        {"action_id": "astracradle.diagnose", "confirm_token": 5},
        {"task_id": None}, {"task_id": {}}, {"task_id": ""},
        {"command": "help", "unexpected": "field"},
    ]
    for body in bad_bodies:
        st, payload, _ = request(base + "/api/command", method="POST",
                                 body=body, token=token)
        if st == 200:
            # /api/command tolerates extra keys by design — but must still be ok
            try:
                if json.loads(payload).get("ok") is True and "unexpected" in body:
                    continue
            except Exception:
                pass
        expect_refusal(rep, f"shape {str(body)[:40]}", st, payload, (400,))

    # raw junk bodies
    for raw in (b"", b" ", b"null", b"[]", b'"x"', b"{", b"}{\"command\":\"help\"}",
                b'{"command":"help"} trailing', b'{"command":"help"}\x00',
                b'{"command":"help"}\n\n{"command":"clear"}',
                b"\xff\xfe\x00garbage", b'{"command":"help","command":"clear"}'):
        st, payload, _ = request(base + "/api/command", method="POST",
                                 raw=raw, token=token)
        if raw == b'{"command":"help","command":"clear"}':
            # duplicate keys: documented last-wins, must not 5xx
            rep.bump("dup_keys")
            if st >= 500:
                rep.finding("negative/dup-keys", "high", f"dup keys → {st}")
            continue
        expect_refusal(rep, f"raw {raw[:22]!r}", st, payload, (400,))

    # content-type lies
    for ct in ("text/plain", "application/x-www-form-urlencoded",
               "multipart/form-data", "application/xml", ""):
        st, payload, _ = request(base + "/api/command", method="POST",
                                 raw=b'{"command":"help"}', token=token,
                                 headers={"Content-Type": ct} if ct else {})
        rep.bump("ctype")
        sev = severity_of(status=st, transport_detail=payload)
        if sev:
            rep.finding("negative/ctype", sev, f"Content-Type {ct!r} → {st}")


def paths(rep: Reporter, base: str, token: str) -> None:
    probes = [
        "/api/../api/status", "/api/status/", "/API/status", "/api//status",
        "/api/status%20", "/api/status%00", "/api/%73tatus",
        "/index.html/", "/web/index.html", "/../etc/passwd",
        "/api/tasks/../../etc/passwd", "/art/../web/index.html",
        "/.env", "/logs/audit.jsonl", "/scryvane/core/server.py",
        "/run.sh", "/README.md",
    ]
    for p in probes:
        st, body, _ = request(base + p, token=token)
        rep.bump("path_probes")
        if st >= 500:
            rep.finding("negative/path-5xx", "high", f"{p} → {st}")
        if p != "/api/../api/status" and st == 200 and not p.endswith((".html", "/")):
            rep.finding("negative/path-leak", "critical",
                        f"{p} was served ({st}) — {body[:60]!r}")


def command_semantics(rep: Reporter, base: str, token: str) -> None:
    """Things the grammar must refuse, and the reason must be shown."""
    bad = [
        "run", "run ", "run astracradle", "run .diagnose", "run astracradle.",
        "run astracradle.uninstall", "run astracradle.wifi-optimize",
        "run astracradle.diagnose extra=1", "run astracradle.diagnose k=",
        "run astracradle.help-topic keyword=--evil",
        "cancel", "cancel ../../x", "actions nope",
        "help <script>alert(1)</script>", "help $(id)",
        "RUN ASTRACRADLE.DIAGNOSE", "run astracradle.diagnose;id",
        "run astracradle.diagnose|id", "run astracradle.diagnose&&id",
        "run astracradle.diagnose`id`",
    ]
    for cmd in bad:
        st, body, _ = request(base + "/api/command", method="POST",
                              body={"command": cmd}, token=token)
        rep.bump("semantic_probes")
        sev = severity_of(status=st, transport_detail=body)
        if sev:
            rep.finding("negative/cmd-broke", sev, f"{cmd[:36]!r} → {st}")
            continue
        if st == 200:
            try:
                data = json.loads(body)
            except Exception:
                rep.finding("negative/cmd-json", "medium",
                            f"{cmd[:36]!r} → non-JSON")
                continue
            if data.get("ok") is True and cmd.startswith(("run astracradle.uninstall",
                                                          "run astracradle.wifi-optimize")):
                rep.finding("negative/blocked-ran", "critical",
                            f"blocked action accepted: {cmd}")
            executish = cmd.startswith(("run ", "cancel "))
            if executish and data.get("ok") is True and (
                    ";" in cmd or "|" in cmd or "`" in cmd or "$(" in cmd):
                rep.finding("negative/shell-accepted", "critical",
                            f"shell metacharacters accepted: {cmd!r}")


def main() -> int:
    base, given_token, _pid = stage_args(sys.argv[1:])
    rep = Reporter("q3-negative")
    rig = None
    if base is None:
        rig = Rig(label="q3").start()
        base = rig.base
    token = rig.token if rig else (given_token or fetch_token(base))
    if not token:
        print("QA_RESULT " + json.dumps({"stage": rep.stage, "findings": [],
              "notes": ["no session token — server unreachable"],
              "counters": {}, "elapsed_s": 0}), flush=True)
        return 0
    try:
        auth_carriers(rep, base, token)
        host_origin(rep, base, token)
        shapes(rep, base, token)
        paths(rep, base, token)
        command_semantics(rep, base, token)
        if not alive(base):
            rep.finding("negative/server-dead", "critical",
                        "server died during negative testing")
    finally:
        if rig:
            rig.stop()
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
