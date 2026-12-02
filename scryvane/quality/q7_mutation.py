"""Q7 — MUTATION TESTING.

Break the source on purpose, one behaviour at a time, and check that the test
suite *notices*. A mutant that survives is a blind spot: the code could be
wrong in exactly that way and every test would still pass.

Safety: each mutation is applied to a backed-up file, the suite is run in a
subprocess with a hard timeout, and the original bytes are restored and
sha256-verified in a `finally` (plus an atexit guard, so a crash cannot leave
the tree mutated).

Run:  python3 scryvane/quality/q7_mutation.py [--suite "scryvane/tests"]
"""

from __future__ import annotations

import atexit
import hashlib
import io
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.quality.common import PKG, ROOT, Reporter  # noqa: E402

# (label, file, original snippet, mutated snippet, why it matters)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("auth/verify-empty-token", "core/security.py",
     "        if not token:\n            return False",
     "        if not token:\n            return True",
     "empty token accepted as valid"),
    ("auth/session-cap", "core/security.py",
     "            if len(self._tokens) >= MAX_SESSIONS:",
     "            if len(self._tokens) >= 120000:",
     "session cap effectively removed"),
    ("host-guard", "core/security.py",
     "        if not host_header:\n            return False\n        host = host_header.strip().lower()\n        # Strip port",
     "        if not host_header:\n            return True\n        host = host_header.strip().lower()\n        # Strip port",
     "missing Host header accepted (DNS-rebinding)"),
    ("origin-guard", "core/security.py",
     "        return origin_host == host",
     "        return True",
     "cross-origin POST accepted (CSRF guard disabled)"),
    ("body-cap", "core/security.py",
     "MAX_BODY_BYTES = 64 * 1024",
     "MAX_BODY_BYTES = 64 * 1024 * 1024",
     "request body cap raised 1000x"),
    ("confirm-double-spend", "core/registry.py",
     "            if pending.action_id != action_id or pending.payload.get(\"args\") != args:\n                return None   # reject attacker's replay, keep owner's pending\n            return self._confirms.pop(token, None)",
     "            if pending.action_id != action_id or pending.payload.get(\"args\") != args:\n                return None   # reject attacker's replay, keep owner's pending\n            return self._confirms.get(token)",
     "confirmation can be spent twice"),
    ("cooldown", "core/runner.py",
     "                if now - last < ACTION_COOLDOWN_S:\n                    raise SecurityError(\"action cooling down — retry shortly\", 429)",
     "                if False:\n                    raise SecurityError(\"action cooling down — retry shortly\", 429)",
     "anti-hammer cooldown removed"),
    ("ansi-strip", "core/runner.py",
     '    return re.sub(\n        r"\\x1b(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\\x07\\x1b]*(?:\\x07|\\x1b\\\\)?)", "", text\n    )',
     "    return text",
     "ANSI stripping removed from child output"),
    ("shell-meta-gate", "core/commands.py",
     "        if _SHELLISH_RE.search(value):",
     "        if False:",
     "parser's shell-metacharacter gate removed"),
    ("confirm-before-cooldown", "core/server.py",
     "            if RUNNER.is_cooling(action_id):",
     "            if False:",
     "F-10 regression: cooldown can burn the confirmation again"),
    ("confirm-liveness", "core/server.py",
     "            if not REGISTRY.peek_confirm(token, action_id, args):",
     "            if False:",
     "dead confirmations accepted up to the cooldown gate"),
    ("updater-host-allowlist", "core/updater.py",
     "    if not host or host not in allowed_hosts():",
     "    if not host:",
     "updater pulls from any host (allowlist removed)"),
    ("updater-dirty-guard", "core/updater.py",
     "    if dirty_files(target.path):",
     "    if False:",
     "updater updates over uncommitted work"),
    ("updater-ff-only", "core/updater.py",
     '["merge", "--ff-only", "--quiet", "FETCH_HEAD"]',
     '["merge", "--quiet", "FETCH_HEAD"]',
     "updater merges instead of fast-forwarding (history rewritten)"),
    ("updater-traceglass-argv", "modules/traceglass.py",
     "            if not _LITERAL_RE.fullmatch(tok):",
     "            if False:",
     "manifest argv charset gate removed"),
]


# Which unit tests are supposed to KILL each mutant. When a dependency is
# missing those tests skip, and a "survivor" is then unassessable rather than a
# blind spot — reported as skipped, not as a finding.
COVERS: dict[str, tuple[str, ...]] = {
    "cooldown": ("test_cooldown_enforces_gap",),
    "confirm-before-cooldown": ("test_confirm_survives_cooldown",),
    "confirm-liveness": ("test_confirm_two_step",),
    "auth/verify-empty-token": ("test_token", "test_auth", "test_verify"),
    "updater-host-allowlist": ("test_rejects_other_hosts",),
    "updater-dirty-guard": ("test_dirty_worktree_never_moves",),
    "updater-ff-only": ("test_merge_refuses_non_fast_forward",),
    "updater-traceglass-argv": ("test_shell_metacharacter_token_rejected",),
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_BACKUPS: dict[str, bytes] = {}


def _restore_all() -> None:
    for path, data in list(_BACKUPS.items()):
        try:
            with open(path, "rb") as fh:
                current = fh.read()
            if current != data:
                with open(path, "wb") as fh:
                    fh.write(data)
        except Exception:
            pass


atexit.register(_restore_all)


def skipped_tests() -> set[str]:
    """Names of tests that SKIP here (missing dependency), via the loader.

    Reading the decorated objects is exact; parsing verbose output is brittle
    (unittest wraps long test descriptions, which hid a skip and produced a
    phantom mutation survivor).
    """
    try:
        import unittest
        suite = unittest.TestLoader().discover(
            str(ROOT / "scryvane" / "tests"), top_level_dir=str(ROOT))
    except Exception:
        return set()
    names: set[str] = set()

    def walk(node) -> None:
        if isinstance(node, unittest.TestSuite):
            for child in node:
                walk(child)
        else:
            # skip decorators set the flag on the METHOD (and sometimes the
            # class), never on the instance — check both.
            method = getattr(node, node._testMethodName, None)  # noqa: SLF001
            if (getattr(node, "__unittest_skip__", False)
                    or getattr(method, "__unittest_skip__", False)):
                names.add(node._testMethodName)  # noqa: SLF001

    walk(suite)
    return names


def run_suite(timeout: float = 180.0) -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    try:
        p = subprocess.run(
            [sys.executable, "-m", "unittest", "discover",
             "-s", "scryvane/tests", "-t", "."],
            cwd=str(ROOT), env=env, capture_output=True, text=True,
            timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)[-1500:]
    except subprocess.TimeoutExpired:
        return 124, "suite timed out (counts as killed)"


def main() -> int:
    rep = Reporter("q7-mutation")
    skipped = skipped_tests()
    if skipped:
        rep.note(f"{len(skipped)} tests skip here (missing dependency) — "
                 f"mutants they would kill are reported as skipped")
    for label, rel, old, new, why in MUTANTS:
        path = PKG / rel
        if not path.exists():
            rep.finding("mut/stale-path", "low", f"{label}: {rel} missing")
            continue
        original = path.read_bytes()
        text = original.decode("utf-8")
        if old not in text:
            rep.finding("mut/stale-snippet", "low",
                        f"{label}: snippet no longer in {rel} — update the mutant")
            continue
        if text.count(old) != 1:
            rep.finding("mut/ambiguous", "low",
                        f"{label}: snippet appears {text.count(old)}x in {rel}")
            continue
        _BACKUPS[str(path)] = original
        try:
            path.write_bytes(text.replace(old, new, 1).encode("utf-8"))
            code, tail = run_suite()
            rep.bump("mutants_run")
            if code == 0:
                covers = COVERS.get(label, ())
                if covers and all(any(c in name for name in skipped)
                                  for c in covers):
                    rep.bump("mutants_skipped")
                    rep.note(f"{label}: unassessable — its covering tests are "
                             f"skipped in this environment")
                else:
                    rep.finding("mut/survived", "high",
                                f"{label}: suite passed with the mutation applied "
                                f"({why}) — no test covers this")
            else:
                rep.bump("mutants_killed")
        finally:
            with open(path, "wb") as fh:
                fh.write(original)
            with open(path, "rb") as fh:
                if _sha(fh.read()) != _sha(original):
                    rep.finding("mut/restore-failed", "critical",
                                f"{label}: {rel} could not be restored!")
            _BACKUPS.pop(str(path), None)

    total = rep.counters.get("mutants_run", 0)
    killed = rep.counters.get("mutants_killed", 0)
    skipped_n = rep.counters.get("mutants_skipped", 0)
    scored = total - skipped_n
    rep.note(f"mutation score: {killed}/{scored} killed "
             f"({(killed / scored * 100) if scored else 0:.0f}%)"
             + (f" — {skipped_n} unassessable (dependency missing)"
                if skipped_n else ""))
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
