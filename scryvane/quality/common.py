"""Shared plumbing for the quality gauntlet stages.

Every stage:
  * collects findings (a finding = the program misbehaved, not a rejected attack)
  * prints one `QA_RESULT {...}` line on stdout
  * exits with its finding count (0 = clean)

A stage can run standalone (spins its own server rig) or be handed a running
server by the gauntlet (`--url` + `--pid`), so the gauntlet can measure the
same process across stages.
"""

from __future__ import annotations

import json
import os
import random
import socket
import string
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# Repo root = the directory that contains the `scryvane` package. Derived from
# this file so the checkout runs from any path (no hardcoded home directory).
ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / "scryvane"
DEFAULT_TIMEOUT = 10.0


# ---------------------------------------------------------------- reporting
class Reporter:
    def __init__(self, stage: str) -> None:
        self.stage = stage
        self.findings: list[dict] = []
        self.notes: list[str] = []
        self.counters: dict[str, int] = {}
        self.t0 = time.time()

    def bump(self, key: str, n: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + n

    def note(self, text: str) -> None:
        if len(self.notes) < 40:
            self.notes.append(text)

    def finding(self, fid: str, severity: str, detail: str) -> None:
        rec = {"stage": self.stage, "id": fid, "severity": severity,
               "detail": detail}
        if any(f["id"] == fid and f["detail"] == detail for f in self.findings):
            return
        self.findings.append(rec)

    def emit(self) -> int:
        payload = {
            "stage": self.stage,
            "findings": self.findings,
            "notes": self.notes,
            "counters": self.counters,
            "elapsed_s": round(time.time() - self.t0, 2),
        }
        print("QA_RESULT " + json.dumps(payload), flush=True)
        return len(self.findings)


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ------------------------------------------------------------------- server
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Rig:
    """A dedicated Scryvane server process for black-box stages."""

    def __init__(self, astra_dir: str | None = None, port: int | None = None,
                 label: str = "rig", root: Path | None = None) -> None:
        self.port = port or _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.astra_dir = astra_dir
        self.label = label
        # A rig can run a *copy* of the tree (the stack stage needs a layout
        # with no vendored module checkouts, which the real root always has).
        self.root = Path(root) if root else ROOT
        self.proc: subprocess.Popen | None = None
        self.token = ""

    # -- lifecycle ------------------------------------------------------
    def start(self, wait: float = 20.0) -> "Rig":
        env = dict(os.environ)
        env["SCRYVANE_PORT"] = str(self.port)
        env["SCRYVANE_HOST"] = "127.0.0.1"
        env["PYTHONPATH"] = str(self.root)
        env["SCRYVANE_AUTO_UPDATE"] = "0"   # stages are deterministic: no pulling
        env.pop("SCRYVANE_ASTRA_DIR", None)
        if self.astra_dir:
            env["SCRYVANE_ASTRA_DIR"] = self.astra_dir
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "scryvane.core.server"],
            cwd=str(self.root), env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True,
        )
        deadline = time.time() + wait
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out = self.proc.stderr.read().decode(errors="replace")[-800:]
                raise RuntimeError(f"rig died on startup: {out}")
            try:
                st, body, _ = self.get("/", timeout=1.5)
                if st == 200:
                    self.token = extract_token(body)
                    return self
            except Exception:
                time.sleep(0.15)
        raise RuntimeError("rig did not become ready")

    def stop(self) -> None:
        if not self.proc:
            return
        try:
            self.proc.terminate()
            self.proc.wait(timeout=8)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        self.proc = None

    def __enter__(self) -> "Rig":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- probing --------------------------------------------------------
    def get(self, path: str, token: str | None = None, timeout: float = DEFAULT_TIMEOUT):
        return request(self.base + path, token=token, timeout=timeout)

    def post(self, path: str, body=None, token: str | None = None,
             raw: bytes | None = None, headers: dict | None = None,
             timeout: float = DEFAULT_TIMEOUT):
        return request(self.base + path, method="POST", body=body, raw=raw,
                       token=token, headers=headers, timeout=timeout)

    def ping(self) -> bool:
        """Alive means "answered at all" — a rate-limit 429 is still alive."""
        try:
            st, _, _ = self.get("/", timeout=5)
            return st in (200, 401, 403, 429)
        except Exception:
            return False

    # -- process metrics ------------------------------------------------
    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc else None

    def rss_mb(self) -> float:
        return _read_kb(self.pid, "VmRSS") / 1024.0

    def threads(self) -> int:
        st = _read_status(self.pid)
        return int(st.get("Threads", 0) or 0)

    def fds(self) -> int:
        try:
            return len(os.listdir(f"/proc/{self.pid}/fd"))
        except Exception:
            return -1

    def cpu_ticks(self) -> int:
        try:
            with open(f"/proc/{self.pid}/stat") as fh:
                parts = fh.read().split()
            return int(parts[13]) + int(parts[14])
        except Exception:
            return -1


def _read_status(pid: int | None) -> dict:
    if not pid:
        return {}
    out = {}
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                out[k.strip()] = v.strip()
    except Exception:
        pass
    return out


def _read_kb(pid: int | None, key: str) -> float:
    raw = _read_status(pid).get(key, "0 kB").split()
    try:
        return float(raw[0])
    except Exception:
        return 0.0


# ------------------------------------------------------------------ request
def request(url: str, *, method: str = "GET", body=None, raw: bytes | None = None,
            token: str | None = None, headers: dict | None = None,
            timeout: float = DEFAULT_TIMEOUT):
    """Return (status, body_bytes, headers). status 0 = transport failure."""
    data = raw if raw is not None else (
        json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("X-Scryvane-Token", token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(400_000), dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            payload = e.read(400_000)
        except Exception:
            payload = b""
        return e.code, payload, dict(e.headers)
    except (UnicodeEncodeError, UnicodeError) as e:
        return 0, b"CLIENT_ENC_REFUSED: " + str(e).encode(), {}
    except Exception as e:
        return 0, f"{type(e).__name__}: {e}".encode()[:400], {}


def request_retry(url: str, *, retries: int = 3, **kw):
    """Like request(), but rides out a rate-limit 429 (defender, not a defect).

    Boundary/negative assertions care about the answer the server *would* give,
    so a 429 is retried with backoff instead of being mistaken for it.
    """
    st, body, headers = request(url, **kw)
    for i in range(1, retries):
        if st != 429:
            break
        time.sleep(1.0 + 0.8 * i)
        st, body, headers = request(url, **kw)
    return st, body, headers


def extract_token(html: bytes) -> str:
    """Pull the session token from the page (never trust the first content=)."""
    txt = html.decode("utf-8", errors="replace")
    marker = 'name="scryvane-token" content="'
    try:
        i = txt.index(marker) + len(marker)
        return txt[i:txt.index('"', i)]
    except ValueError:
        return ""


# ------------------------------------------------------------------ payloads
INTERESTING = [
    "", " ", "\x00", "\r\n", "\t", "null", "None", "NaN", "Infinity", "-1",
    "0", "1", "9" * 40, "-" + "9" * 40, "1e309", "0x10", "١٢٣", "🙂", "🕸",
    "\u202e", "\u200b", "\ufeff", "%00", "../../etc/passwd", "${IFS}",
    "$(id)", "`id`", ";id", "|id", "&&id", "||id", "a" * 5000,
    "ＡＢＣ", "ſcryvane", "scryvane\x00", "<script>alert(1)</script>",
    '{"a":1}', "[]", "{}", "true", "false", "\ud800", "0" * 10000,
]

BYTE_SOUP = [
    b"\x00", b"\xff\xfe", b"\x1b[31m", b"%s%s%s", b"\x00" * 64,
    bytes(range(256)), b"{{7*7}}", b"<svg onload=alert(1)>",
    b'{"a":"' + b"\\u0000" * 10 + b'"}',
]

WORDS = ["run", "help", "status", "modules", "actions", "tasks", "cancel",
         "audit", "version", "clear", "astracradle", "self-check", "diagnose"]


def random_text(rng: random.Random, n: int | None = None) -> str:
    n = n if n is not None else rng.randint(0, 80)
    alphabet = string.printable + "éüñ日本🙂\x00\x1b\r\n"
    return "".join(rng.choice(alphabet) for _ in range(n))


def random_command(rng: random.Random) -> str:
    kind = rng.randint(0, 5)
    if kind == 0:
        return random_text(rng)
    if kind == 1:
        return " ".join(rng.choice(WORDS) for _ in range(rng.randint(1, 5)))
    if kind == 2:
        return rng.choice(["run", "help", "actions"]) + " " + random_text(rng, rng.randint(0, 20))
    if kind == 3:
        return "run astracradle.help-topic keyword=" + rng.choice(INTERESTING)
    if kind == 4:
        return "run " + rng.choice(["astracradle.diagnose", "astracradle.uninstall",
                                    "nope.nope", "astracradle.", ".diagnose"])
    return rng.choice(INTERESTING)


def severity_of(*, status: int, transport_detail: bytes = b"") -> str | None:
    """Classify an HTTP outcome: 5xx/crash/hang is a finding, 4xx is defense."""
    if status == 0:
        if b"timed out" in transport_detail or b"Timeout" in transport_detail:
            return "high"      # hang
        if b"CLIENT_ENC_REFUSED" in transport_detail:
            return None        # client refused before sending
        if b"InvalidURL" in transport_detail or b"URL can't contain" in transport_detail:
            return None        # urllib rejected a control-char path client-side
        return "high"          # connection failure
    if status in (501, 505):
        return None            # correct protocol-level refusals
    if status >= 500:
        return "critical" if status >= 502 else "high"
    return None


def alive(base: str) -> bool:
    """Alive = answered at all (a 401/403/429 is still a living server)."""
    try:
        st, _, _ = request(base + "/", timeout=5)
        return st in (200, 401, 403, 429)
    except Exception:
        return False


def fetch_token(base: str, attempts: int = 12) -> str:
    """Mint a session token, backing off through the issue rate limit."""
    for i in range(attempts):
        st, body, _ = request(base + "/", timeout=8)
        if st == 200:
            tok = extract_token(body)
            if tok:
                return tok
        time.sleep(min(0.4 * (i + 1), 2.5))
    return ""


def stage_args(argv: list[str]) -> tuple[str | None, str, int | None]:
    """Parse the common stage CLI: --url, --token, --pid."""
    base, token, pid = None, "", None
    for i, a in enumerate(argv):
        if a == "--url":
            base = argv[i + 1]
        elif a == "--token":
            token = argv[i + 1]
        elif a == "--pid":
            pid = int(argv[i + 1])
    return base, token, pid


# ---------------------------------------------------------------- unit-spawn
def run_unittest(pattern: str | None = None, timeout: float = 420) -> tuple[int, str]:
    """Run the project's unittest suite; return (exit_code, tail_of_output)."""
    cmd = [sys.executable, "-m", "unittest", "discover", "-s", "scryvane/tests", "-t", "."]
    if pattern:
        cmd += ["-k", pattern]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    try:
        p = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                           timeout=timeout, text=True)
        return p.returncode, (p.stdout + p.stderr)[-4000:]
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"
