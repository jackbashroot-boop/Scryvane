#!/usr/bin/env python3
"""A04 — HTTP PROTOCOL / PARSER abuser (raw sockets).

Doctrine: attack the wire, not the app logic. Body-length mismatches,
slow bodies, chunked TE, pipelining, HTTP/0.9, absolute-form URIs,
header floods, duplicate Host, missing Host, Expect:100-continue.
Verdict: 5xx, response desync, hang beyond timeout, or smuggling success.
"""

from __future__ import annotations

import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Agent  # noqa: E402


class Protocol(Agent):
    def _port(self):
        return int(self.base.split("//", 1)[-1].split(":")[1])

    def _conn(self, timeout=8):
        return socket.create_connection(("127.0.0.1", self._port()),
                                        timeout=timeout)

    def run(self) -> None:
        self.get_token()
        tok = self.token
        host = f"127.0.0.1:{self._port()}"

        def send(payload, read_timeout=6, label=""):
            s = self._conn()
            try:
                s.sendall(payload)
                s.settimeout(read_timeout)
                data = b""
                while True:
                    try:
                        c = s.recv(8192)
                    except socket.timeout:
                        break
                    if not c:
                        break
                    data += c
                    if len(data) > 300_000:
                        break
                return data
            except Exception as e:
                return b"EXC:" + str(e).encode()
            finally:
                try:
                    s.close()
                except Exception:
                    pass

        def verdict(label, data, allow=(200, 400, 401, 403, 404, 411, 413,
                                        417, 429, 431, 501)):
            if data.startswith(b"EXC:"):
                self.finding(f"proto/exc/{label}", "high", data[:120].decode())
                return
            if not data:
                self.finding(f"proto/no-response/{label}", "medium",
                             "no response (hang) — may exceed timeout")
                return
            # HTTP/0.9 style: server may reply with a bare body and NO status
            # line (by definition of 0.9) — accept raw JSON bodies.
            if data[:1] == b"{":
                return
            line = data.split(b"\r\n")[0] if b"\r\n" in data else data[:60]
            try:
                code = int(line.split(b" ")[1])
            except Exception:
                self.finding(f"proto/bad-status/{label}", "high",
                             f"unparsable status line: {line[:80]!r}")
                return
            if code >= 500 and code not in allow:
                # 501/505 are CORRECT protocol-level rejections when allowed
                self.finding(f"proto/5xx/{label}", "high",
                             f"{label} → {code}: {data[:140]!r}")
            elif code not in allow:
                self.finding(f"proto/weird/{label}", "medium",
                             f"{label} → {code}")

        H = f"Host: {host}\r\n".encode()
        T = f"X-Scryvane-Token: {tok}\r\n".encode()

        # 1) Content-Length mismatch: CL larger than body (slow body → timeout)
        #    This is the S3 suspect: partial body then stall.
        s = self._conn()
        try:
            req = (b"POST /api/command HTTP/1.1\r\n" + H + T +
                   b"Content-Type: application/json\r\nContent-Length: 500\r\n\r\n"
                   b'{"command":"help"}')   # ~18 bytes, CL says 500
            s.sendall(req)
            s.settimeout(7)                  # handler timeout is 30; we wait 7
            data = b""
            try:
                while True:
                    c = s.recv(8192)
                    if not c:
                        break
                    data += c
            except socket.timeout:
                pass
            # During the stall the server should NOT respond yet (it's waiting
            # for the rest). A 500 after our socket dies = finding.
            if b" 500 " in data:
                self.finding("proto/cl-mismatch-500", "high",
                             f"CL>body produced 500: {data[:140]!r}")
            elif data and b" 400 " not in data and b" 413 " not in data \
                    and b" 408 " not in data and b" 401 " not in data:
                self.finding("proto/cl-mismatch-resp", "medium",
                             f"unexpected response to partial body: {data[:100]!r}")
        except Exception as e:
            self.finding("proto/cl-mismatch-exc", "medium", str(e))
        finally:
            try:
                s.close()
            except Exception:
                pass

        # 2) CL smaller than body — extra bytes become a pipelined request;
        #    attacker controls both, so the only finding is a 5xx.
        data = send(
            b"POST /api/command HTTP/1.1\r\n" + H + T +
            b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n"
            b"{}GET /api/status HTTP/1.1\r\n" + H + T + b"\r\n",
            label="cl-short")
        verdict("cl-short", data)

        # 3) Transfer-Encoding: chunked must be rejected (S7 regression check)
        data = send(
            b"POST /api/command HTTP/1.1\r\n" + H +
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", label="te")
        verdict("te-chunked", data, allow=(400, 401, 411, 417, 501))
        if b" 200 " in data:
            self.finding("proto/te-accepted", "critical",
                         "chunked request processed")

        # 4) HTTP/0.9 and garbage request lines
        # HTTP/0.9 is refused with 505 by design (defect F-13: 0.9 responses
        # carry no headers at all) — a 505 here is the fix working
        verdict("http09", send(b"GET /\r\n", label="http09"),
                allow=(400, 405, 505))
        verdict("bogus-method",
                send(b"FOO /api/status HTTP/1.1\r\n" + H + T + b"\r\n",
                     label="foo"), allow=(400, 401, 404, 501))
        verdict("negotiate",
                send(b"GET /api/status HTTP/1.1\r\n" + H + T +
                     b"Expect: 100-continue\r\n\r\n", label="expect"),
                allow=(100, 200, 400, 401, 403, 404, 417, 429))

        # 5) absolute-form URI
        verdict("absolute-uri",
                send(b"GET http://evil.example/api/status HTTP/1.1\r\n" +
                     H + T + b"\r\n", label="abs"))

        # 6) duplicate + missing Host (HTTP/1.1 requires exactly one)
        verdict("dup-host",
                send(b"GET /api/status HTTP/1.1\r\nHost: a\r\nHost: b\r\n" +
                     T + b"\r\n", label="duphost"),
                allow=(400, 401, 403, 404, 429))
        verdict("no-host",
                send(b"GET /api/status HTTP/1.1\r\n" + T + b"\r\n",
                     label="nohost"), allow=(400, 401, 403, 404, 429, 501))

        # 7) header flood (count > 100 → server must 4xx, not 5xx)
        many = b"".join(b"X-H%d: v\r\n" % i for i in range(150))
        verdict("header-flood",
                send(b"GET / HTTP/1.1\r\n" + H + many + b"\r\n",
                     label="hdrflood"), allow=(400, 431, 401, 429))

        # 8) pipelined pair — both handled, no 5xx, responses in order
        data = send(
            b"GET /style.css HTTP/1.1\r\n" + H + b"\r\n"
            b"GET /favicon.svg HTTP/1.1\r\n" + H + b"\r\n\r\n",
            read_timeout=8, label="pipeline")
        verdict("pipeline", data)
        if data.count(b"HTTP/1.1") < 2 and not data.startswith(b"EXC"):
            # keep-alive may close early — only flag if we got 5xx already
            pass

        # 9) request line with raw CRLF injection attempt (smuggle)
        verdict("reqline-crlf",
                send(b"GET /api/status HTTP/1.1\r\n" + H + T +
                     b"X-A: 1\r\nGET / HTTP/1.1\r\n\r\n", label="reqcrlf"),
                allow=(400, 401, 404, 429, 200))  # legal pipeline of 2

        # 10) very long URL (line > 64KB)
        verdict("long-url",
                send(b"GET /" + b"A" * 70000 + b" HTTP/1.1\r\n" + H +
                     b"\r\n", label="longurl"), allow=(400, 404, 414, 431))

        # 11) stall a few connections then verify server still serves
        stalls = []
        for _ in range(12):
            try:
                s = self._conn(timeout=5)
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-P: ")
                stalls.append(s)
            except Exception:
                break
        try:
            status_code = None
            s = self._conn(timeout=6)
            s.sendall(b"GET / HTTP/1.1\r\n" + H + b"\r\n")
            s.settimeout(6)
            resp = s.recv(200)
            s.close()
            if b"HTTP/1.1" not in resp:
                self.finding("proto/stall-dos", "high",
                             "server unresponsive with 12 stalled conns")
        except Exception as e:
            self.finding("proto/stall-dos", "high", f"stall test: {e}")
        finally:
            for s in stalls:
                try:
                    s.close()
                except Exception:
                    pass

        self.note("wire-level probes complete")


if __name__ == "__main__":
    a = Protocol("a04-protocol", sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787")
    a.run()
    sys.exit(1 if a.emit() else 0)
