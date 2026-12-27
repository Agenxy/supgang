#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Tests of the Linux acceptance tool itself, without a service. GPL-3.0-or-later."""

import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
spec = importlib.util.spec_from_file_location("accept", Path(__file__).with_name("accept_linux_service.py"))
accept = importlib.util.module_from_spec(spec)
spec.loader.exec_module(accept)


def fails():
    raise accept.Failure("connection from 192.0.2.7 and 2001:db8::1 was lost")


class AcceptanceTests(unittest.TestCase):
    def outcome(self, *checks, seconds=60):
        plan = accept.Plan()
        for name, function, essential in checks:
            plan.add(name, essential)(function)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            passed = plan.run(seconds)
        return passed, output.getvalue()

    def test_only_a_full_pass_is_a_pass(self):
        self.assertTrue(self.outcome(("one", lambda: None, False))[0])
        self.assertFalse(self.outcome()[0], "no check at all proves nothing")
        passed, output = self.outcome(("one", fails, False), ("two", lambda: None, False))
        self.assertFalse(passed)
        self.assertIn("ok   two", output)
        self.assertIn("1 of 2 checks passed", output)

    def test_a_check_that_does_not_run_fails_the_whole(self):
        ran = []
        passed, output = self.outcome(("one", fails, True), ("two", lambda: ran.append(2), False))
        self.assertFalse(passed)
        self.assertEqual(ran, [])
        self.assertIn("NOT RUN two", output)
        passed, output = self.outcome(("late", lambda: ran.append(3), False), seconds=-1)
        self.assertFalse(passed)
        self.assertEqual(ran, [])
        self.assertIn("NOT RUN late", output)

    def test_a_slow_command_is_a_failure_and_addresses_are_not_printed(self):
        def slow():
            raise subprocess.TimeoutExpired("ssh", 1)
        self.assertFalse(self.outcome(("slow", slow, False))[0])
        _, output = self.outcome(("lost", fails, False))
        self.assertNotIn("192.0.2.7", output)
        self.assertNotIn("2001:db8::1", output)

    def test_every_check_is_registered_once_and_none_can_say_it_was_skipped(self):
        plan = accept.Plan()
        a, b = (accept.Account(name, Path("/nonexistent")) for name in (accept.A, accept.B))
        accept.service_checks(plan, a, Path("/nonexistent"))
        accept.setup_checks(plan, a)
        accept.network_checks(plan, a, b, 1)
        accept.removal_checks(plan, a, b)
        names = [name for name, _, _ in plan.checks]
        self.assertEqual(len(names), len(set(names)))
        for part in ("stock account", "killed", "replace", "ufw", "firewalld", "nobody logged in", "1 MiB",
                     "network address", "suspend", "uninstall"):
            self.assertTrue(any(part in name for name in names), part)

    def test_it_refuses_a_machine_nobody_called_disposable(self):
        with patch.object(sys, "argv", ["accept_linux_service.py", "--program", "a", "--second", "b"]), \
             patch.object(accept, "run") as run, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                accept.main()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
