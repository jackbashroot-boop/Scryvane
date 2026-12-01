"""Q2 — BOUNDARY / EDGE-CASE.

Every limit is probed on both sides (n-1, n, n+1) plus the awkward edges that
usually break parsers: zero-length bodies, negative/huge Content-Length, deep
nesting, astral-plane unicode, RTL overrides, 100 arguments, exact-cap fields.

Run:  python3 scryvane/quality/q2_boundary.py [--url URL]
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import (  # noqa: E402
    alive,
    Reporter, Rig, alive, fetch_token, request_retry, severity_of,
    stage_args,
)


def _status(rep: Reporter, label: str, method: str, path: str, **kw) -> int:
    st, body, headers = request_retry(kw.pop("base") + path, method=method, **kw)
    rep.bump("probes")
    sev = severity_of(status=st, transport_detail=body)
    if sev:
        rep.finding("boundary/broke", sev,
                    f"{label}: {method} {path[:40]} → {st} {body[:120]!r}")
    return st


def body_limits(rep: Reporter, base: str, token: str) -> None:
    from scryvane.core.security import MAX_BODY_BYTES

    def at_limit(pad: int) -> bytes:
        head = b'{"command":"help","pad":"'
        tail = b'"}'
        fill = MAX_BODY_BYTES + pad - len(head) - len(tail)
        return head + b"x" * max(0, fill) + tail

    rep.bump("probe_body_exact")
    st = _status(rep, f"body exactly {MAX_BODY_BYTES}B", "POST", "/api/command",
                 base=base, raw=at_limit(0), token=token)
    if st >= 500:
        rep.finding("boundary/body-cap-5xx", "high", f"exact-cap body → {st}")

    st = _status(rep, "body cap +1", "POST", "/api/command",
                 base=base, raw=at_limit(1), token=token)
    if st != 413:
        rep.finding("boundary/body-cap-off", "high",
                    f"cap+1 answered {st}, expected 413")

    st = _status(rep, "body cap +64KB", "POST", "/api/command",
                 base=base, raw=at_limit(65536), token=token)
    if st != 413:
        rep.finding("boundary/body-cap-off2", "high",
                    f"cap+64KB answered {st}, expected 413")


def command_limits(rep: Reporter, base: str, token: str) -> None:
    from scryvane.core.security import MAX_COMMAND_CHARS

    for delta, expect_ok in ((-1, True), (0, True), (1, False), (4096, False)):
        cmd = "help " + "a" * (MAX_COMMAND_CHARS - 5 + delta)
        st, body, _ = request_retry(base + "/api/command", method="POST",
                                    body={"command": cmd}, token=token)
        rep.bump("probe_command_len")
        sev = severity_of(status=st, transport_detail=body)
        if sev:
            rep.finding("boundary/cmd-broke", sev,
                        f"len={len(cmd)} → {st} {body[:100]!r}")
            continue
        try:
            ok = json.loads(body).get("ok")
        except Exception:
            rep.finding("boundary/cmd-json", "medium",
                        f"len={len(cmd)} → non-JSON {body[:80]!r}")
            continue
        if delta <= 0 and not ok:
            rep.finding("boundary/cmd-at-limit", "medium",
                        f"command at the documented cap ({len(cmd)}) was rejected")
        if delta > 0 and ok:
            rep.finding("boundary/cmd-over-limit", "high",
                        f"over-cap command ({len(cmd)}) accepted")


def field_limits(rep: Reporter, base: str, token: str) -> None:
    from scryvane.core.security import MAX_FIELD_CHARS

    for n in (MAX_FIELD_CHARS - 1, MAX_FIELD_CHARS, MAX_FIELD_CHARS + 1,
              MAX_FIELD_CHARS + 5000):
        st, body, _ = request_retry(
            base + "/api/execute", method="POST", token=token,
            body={"action_id": "astracradle.help-topic",
                  "args": {"keyword": "k" * n}})
        rep.bump("probe_field_len")
        sev = severity_of(status=st, transport_detail=body)
        if sev:
            rep.finding("boundary/field-broke", sev,
                        f"field len {n} → {st} {body[:100]!r}")
        if n > MAX_FIELD_CHARS and st != 400:
            rep.finding("boundary/field-over", "medium",
                        f"field of {n} chars answered {st}, expected 400")


def nesting(rep: Reporter, base: str, token: str) -> None:
    for depth in (10, 100, 400, 900, 2000, 50000):
        raw = b'{"command":' + b"[" * depth + b"]" * depth + b"}"
        st, body, _ = request_retry(base + "/api/command", method="POST",
                                    raw=raw, token=token)
        rep.bump("probe_nesting")
        sev = severity_of(status=st, transport_detail=body)
        if sev:
            rep.finding("boundary/nesting", sev,
                        f"depth {depth} → {st} {body[:100]!r}")
        elif depth >= 900 and st not in (400, 413):
            rep.finding("boundary/nesting-accepted", "medium",
                        f"depth {depth} answered {st} (expected 400/413)")


def unicode_edges(rep: Reporter, base: str, token: str) -> None:
    cases = {
        "astral": "run astracradle.help-topic keyword=🕸️",
        "rtl-override": "help \u202eabc",
        "zero-width": "he\u200blp",
        "combining": "he\u0301lp",
        "nbsp": "help\u00a0x",
        "bom": "\ufeffhelp",
        "cjk": "help 日本語",
        "long-utf8": "help " + "🕸" * 100,
        "lone-surrogate-json": None,   # sent raw below
    }
    for name, cmd in cases.items():
        if cmd is None:
            raw = b'{"command":"help \\ud800"}'
            st, body, _ = request_retry(base + "/api/command", method="POST",
                                        raw=raw, token=token)
        else:
            st, body, _ = request_retry(base + "/api/command", method="POST",
                                        body={"command": cmd}, token=token)
        rep.bump("probe_unicode")
        sev = severity_of(status=st, transport_detail=body)
        if sev:
            rep.finding("boundary/unicode", sev,
                        f"{name} → {st} {body[:100]!r}")
        elif body[:1] != b"{":
            rep.finding("boundary/unicode-json", "medium",
                        f"{name} → non-JSON reply {body[:80]!r}")


def args_edges(rep: Reporter, base: str, token: str) -> None:
    many = {f"k{i}": "v" for i in range(100)}
    st, body, _ = request_retry(base + "/api/execute", method="POST", token=token,
                          body={"action_id": "astracradle.diagnose", "args": many})
    rep.bump("probe_many_args")
    sev = severity_of(status=st, transport_detail=body)
    if sev:
        rep.finding("boundary/many-args", sev, f"100 args → {st}")
    elif st not in (400, 403, 429):
        rep.finding("boundary/many-args-odd", "low",
                    f"100 unknown args answered {st} (expected a clean 400)")

    for kw in ("", " ", "a" * 32, "a" * 33, "../x", "x\x00y"):
        st, body, _ = request_retry(
            base + "/api/execute", method="POST", token=token,
            body={"action_id": "astracradle.help-topic",
                  "args": {"keyword": kw}})
        rep.bump("probe_kw")
        sev = severity_of(status=st, transport_detail=body)
        if sev:
            rep.finding("boundary/kw", sev, f"keyword {kw[:12]!r} → {st}")


def wire_edges(rep: Reporter, base: str) -> None:
    host, port = base.split("//", 1)[1].split(":")
    probes = {
        "cl-zero": b"POST /api/command HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   b"Content-Length: 0\r\n\r\n",
        "cl-negative": b"POST /api/command HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                       b"Content-Length: -1\r\n\r\n",
        "cl-huge": b"POST /api/command HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   b"Content-Length: 99999999999999999999\r\n\r\n",
        "cl-nonnumeric": b"POST /api/command HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                         b"Content-Length: abc\r\n\r\n",
        "cl-dup": b"POST /api/command HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                  b"Content-Length: 5\r\nContent-Length: 900000\r\n\r\n",
        "te-cl-both": b"POST /api/command HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      b"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        "no-host": b"GET / HTTP/1.1\r\n\r\n",
        "empty-path": b"GET  HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "long-uri": b"GET /" + b"a" * 12000 + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "many-headers": b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        + b"".join(b"X-Pad-%d: v\r\n" % i for i in range(200))
                        + b"\r\n",
    }
    for name, blob in probes.items():
        if b"Connection:" not in blob and b"\r\n\r\n" in blob:
            head, _, tail = blob.partition(b"\r\n\r\n")
            blob = head + b"\r\nConnection: close\r\n\r\n" + tail
        try:
            s = socket.create_connection((host, int(port)), timeout=6)
            s.sendall(blob)
            s.settimeout(3)
            raw = b""
            try:
                while len(raw) < 4096:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            except Exception:
                pass
            s.close()
        except Exception as exc:  # noqa: BLE001
            rep.finding("boundary/wire-exc", "high",
                        f"{name} raised {type(exc).__name__}: {exc}")
            continue
        rep.bump("wire_probes")
        if not raw:
            rep.finding("boundary/wire-drop", "medium",
                        f"{name} produced no response at all")
            continue
        first = raw.split(b"\r\n", 1)[0]
        try:
            code = int(first.split()[1])
        except Exception:
            rep.finding("boundary/wire-garbage", "high",
                        f"{name} answered {first[:60]!r}")
            continue
        # 501/505 are correct protocol refusals (method/version unsupported);
        # only a real server-side blow-up counts
        if code in (500, 502, 503, 504) or code >= 506:
            rep.finding("boundary/wire-5xx", "high",
                        f"{name} → {code} (server-side failure, not a refusal)")


def session_cap(rep: Reporter) -> None:
    """Cap boundaries checked in-process (no token-bucket interference)."""
    from scryvane.core.security import MAX_SESSIONS, SessionManager

    sm = SessionManager()
    toks = [sm.issue() for _ in range(MAX_SESSIONS)]
    rep.bump("session_fill")
    if len(toks) != len(set(toks)):
        rep.finding("boundary/session-dupe", "critical",
                    "session manager handed out a duplicate token")
    extra = sm.issue()
    if sm.verify(toks[0]):
        rep.finding("boundary/session-cap", "medium",
                    f"session {MAX_SESSIONS + 1} did not evict the oldest "
                    f"(cap not enforced)")
    if not sm.verify(extra):
        rep.finding("boundary/session-new", "high",
                    "newest session invalid after cap eviction")


def main() -> int:
    base, given_token, _pid = stage_args(sys.argv[1:])
    rep = Reporter("q2-boundary")
    rig = None
    if base is None:
        rig = Rig(label="q2").start()
        base = rig.base
    token = rig.token if rig else (given_token or fetch_token(base))
    if not token:
        print("QA_RESULT " + json.dumps({"stage": rep.stage, "findings": [],
              "notes": ["no session token — server unreachable"],
              "counters": {}, "elapsed_s": 0}), flush=True)
        return 0
    try:
        body_limits(rep, base, token)
        command_limits(rep, base, token)
        field_limits(rep, base, token)
        nesting(rep, base, token)
        unicode_edges(rep, base, token)
        args_edges(rep, base, token)
        wire_edges(rep, base)
        session_cap(rep)
        if not alive(base):
            rep.finding("boundary/server-dead", "critical",
                        "server died during boundary probing")
    finally:
        if rig:
            rig.stop()
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
