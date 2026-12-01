"""Command-parser tests — grammar, injection rejection, error hygiene."""

from __future__ import annotations

import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scryvane.core.commands import CommandContext, parse_and_run  # noqa: E402


def _ctx(**overrides):
    def run(action_id, args):
        # Mirror production: unknown action → SecurityError (404 upstream).
        if action_id not in ("astracradle.diagnose", "astracradle.help-topic",
                             "astracradle.lookup-pid"):
            from scryvane.core.security import SecurityError
            raise SecurityError("unknown action", 404)
        return "task123abc"

    defaults = dict(
        status=lambda: {"cpu_pct": 1, "mem_pct": 2, "load1": 0.1,
                        "load5": 0.1, "load15": 0.1, "uptime_s": 9,
                        "mem_used": 1 << 20, "mem_total": 2 << 20},
        modules=lambda: [{"id": "astracradle", "name": "AstraCradle",
                          "enabled": True, "status": "ready"}],
        actions=lambda module=None: [
            {"id": "astracradle.diagnose", "label": "Run diagnostics",
             "risk": "read", "args": []}
        ],
        run=run,
        tasks=lambda: [{"id": "t1", "status": "done", "action_id": "x", "error": ""}],
        cancel=lambda tid: tid == "t1",
        audit=lambda: [{"kind": "execute", "detail": "astracradle.diagnose"}],
    )
    defaults.update(overrides)
    return CommandContext(**defaults)


class TestGrammar(unittest.TestCase):
    def test_help(self):
        r = parse_and_run("help", _ctx())
        self.assertTrue(r.ok)
        self.assertTrue(any("run <mod.action>" in ln for ln in r.lines))

    def test_status(self):
        r = parse_and_run("status", _ctx())
        self.assertTrue(r.ok)
        self.assertEqual(r.kind, "telemetry")

    def test_modules_and_actions(self):
        self.assertTrue(parse_and_run("modules", _ctx()).ok)
        self.assertTrue(parse_and_run("actions", _ctx()).ok)
        self.assertTrue(parse_and_run("actions astracradle", _ctx()).ok)

    def test_run_with_args(self):
        calls = []

        def run(action_id, args):
            calls.append((action_id, args))
            return "tid1"

        r = parse_and_run("run astracradle.help-topic keyword=boot", _ctx(run=run))
        self.assertTrue(r.ok)
        self.assertEqual(calls[0], ("astracradle.help-topic", {"keyword": "boot"}))

    def test_tasks_cancel_audit_version(self):
        self.assertTrue(parse_and_run("tasks", _ctx()).ok)
        self.assertTrue(parse_and_run("cancel t1", _ctx()).ok)
        self.assertFalse(parse_and_run("cancel nope", _ctx()).ok)
        self.assertTrue(parse_and_run("audit", _ctx()).ok)
        self.assertTrue(parse_and_run("version", _ctx()).ok)

    def test_unknown_verb(self):
        r = parse_and_run("frobnicate", _ctx())
        self.assertFalse(r.ok)
        self.assertIn("unknown command", r.lines[0])

    def test_empty_and_whitespace(self):
        self.assertFalse(parse_and_run("", _ctx()).ok)
        self.assertFalse(parse_and_run("   ", _ctx()).ok)


class TestInjectionRejection(unittest.TestCase):
    """The parser must treat shell metacharacters as literal-illegal input."""

    def test_semicolon_chaining_rejected(self):
        r = parse_and_run(
            "run astracradle.help-topic keyword=boot; rm -rf /", _ctx()
        )
        # ';' lands inside the k=v value → keyword validator must refuse.
        self.assertFalse(r.ok)

    def test_subshell_rejected(self):
        r = parse_and_run("run astracradle.help-topic keyword=$(reboot)", _ctx())
        self.assertFalse(r.ok)

    def test_backtick_rejected(self):
        r = parse_and_run("run astracradle.help-topic keyword=`id`", _ctx())
        self.assertFalse(r.ok)

    def test_pipe_rejected(self):
        r = parse_and_run("run astracradle.lookup-pid target=cat|sh", _ctx())
        self.assertFalse(r.ok)

    def test_and_chaining(self):
        r = parse_and_run("run astracradle.help-topic keyword=a&&whoami", _ctx())
        self.assertFalse(r.ok)

    def test_newline_smuggling(self):
        r = parse_and_run("run astracradle.help-topic keyword=a\nstatus", _ctx())
        # newline either rejected by keyword charset or split — never executed raw
        if r.ok:
            # if parsed, args must not contain a newline
            self.assertNotIn("\n", " ".join(r.lines))

    def test_bad_kv_shape(self):
        r = parse_and_run("run astracradle.diagnose --evil", _ctx())
        self.assertFalse(r.ok)

    def test_quoting_unbalanced(self):
        r = parse_and_run('run astracradle.diagnose k="unbalanced', _ctx())
        self.assertFalse(r.ok)

    def test_overlong_input(self):
        """F-11 (fuzzing): over-long input is a REJECTION, never an exception.

        The parser's contract is to always return a CommandResult; a
        SecurityError escaping here used to bypass the friendly error line.
        """
        r = parse_and_run("help " + "A" * 600, _ctx())
        self.assertFalse(r.ok)
        self.assertTrue(r.lines and r.lines[0].startswith("error:"), r.lines)

    def test_ansi_escape_stripped(self):
        r = parse_and_run("\x1b[31mhelp\x1b[0m", _ctx())
        # verb becomes 'help' after sanitize (ESC stripped) → ok, no raw ESC in lines
        joined = "\n".join(r.lines)
        self.assertNotIn("\x1b", joined)

    def test_no_stack_trace_leak(self):
        r = parse_and_run("run nonexistent.action", _ctx())
        self.assertFalse(r.ok)
        self.assertNotIn("Traceback", " ".join(r.lines))
        self.assertNotIn("File \"", " ".join(r.lines))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestParserNeverRaises(unittest.TestCase):
    """F-11 (fuzzing): parse_and_run must always return a CommandResult."""

    def test_overlong_command_is_rejected_not_raised(self):
        from scryvane.core.security import MAX_COMMAND_CHARS
        res = parse_and_run("help " + "a" * (MAX_COMMAND_CHARS + 50), _ctx())
        self.assertFalse(res.ok)
        self.assertTrue(res.lines and res.lines[0].startswith("error:"), res.lines)
