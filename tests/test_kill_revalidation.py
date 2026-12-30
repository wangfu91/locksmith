"""Run on Windows with python -B tests/test_kill_revalidation.py."""

import os
import subprocess
import sys
import threading
import unittest
from unittest.mock import Mock, patch

import kill_revalidation as driver

# Bound the lifetime of each fixture even if the test runner itself is stopped.
GUARD = """
import os, threading
timer = threading.Timer(15, os._exit, args=(99,))
timer.daemon = True
timer.start()
"""


class RevalidationTests(unittest.TestCase):
    def exercise(self, case, fault=None):
        """Use real pipes and a fake prompt that cannot terminate a process."""
        processes = []
        before = set(threading.enumerate())
        spawn = subprocess.Popen

        def launch(args, **kwargs):
            if args[0] == "fake-scanner":
                if fault == "startup":
                    raise FileNotFoundError("scanner startup")
                pid = processes[0].pid
                header = "Found 1 locker(s) in 0.12s:\n\n"
                if fault == "count":
                    header = "Found 2 locker(s) in 0.12s:\n\n"
                elif fault == "missing_header":
                    header = ""
                candidate = f"pid: {pid if fault != 'wrong_pid' else 0}\nname: fixture\npath: fixture\n\n"
                extra = {"extra": "pid: 0\n", "prefixed": "[2] pid: 0\n"}.get(fault, "")
                warning = "WARNING: Forcefully terminating these processes can cause data loss."
                env = kwargs.get("env", os.environ)
                if env.get("CLICOLOR_FORCE") == "1":
                    warning = f"\x1b[33m{warning}\x1b[0m"
                output = header + candidate + extra + warning
                script = f"print({output!r}); input('Proceed with termination? (y/N): ')"
                if fault == "prompt":
                    script = "input()"
                elif fault == "scan":
                    script += "; threading.Event().wait()"
            else:
                script = driver.CHILD
                if fault == "second" and processes:
                    script = "threading.Event().wait()"
                elif fault in ("ready", "closed", "reopened"):
                    line = f'print("{fault}", flush=True)'
                    self.assertIn(line, script)
                    script = script.replace(line, "threading.Event().wait()")
                elif fault == "eof":
                    script = "pass"
                elif fault == "wrong":
                    script = "print('wrong')"
            child = spawn([sys.executable, "-S", "-c", GUARD + script, args[-1]], **kwargs)
            processes.append(child)
            return child

        try:
            with patch.object(driver.subprocess, "Popen", launch), \
                    patch.object(driver, "RESPONSE_TIMEOUT", 1), \
                    patch.object(driver, "PROMPT_TIMEOUT", 1 if fault == "prompt" else 8), \
                    patch.object(driver, "SCAN_TIMEOUT", 1):
                driver.exercise("fake-scanner", case)
        finally:
            try:
                expected = 1 if fault in ("ready", "startup", "eof", "wrong") else 2
                self.assertEqual(len(processes), 3 if fault == "second" else expected)
                for child in processes:
                    self.assertIsNotNone(child.returncode, "Child was not reaped")
                    for stream in (child.stdin, child.stdout, child.stderr):
                        if stream is not None:
                            self.assertTrue(stream.closed)
                self.assertFalse(set(threading.enumerate()) - before)
            finally:
                for child in processes:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)

    def test_cancel(self):
        self.exercise("cancel")

    def test_prompt_ignores_forced_color_in_parent(self):
        with patch.dict(os.environ, CLICOLOR_FORCE="1", NO_COLOR="0"):
            self.exercise("cancel")
            self.assertEqual(os.environ["CLICOLOR_FORCE"], "1")
            self.assertEqual(os.environ["NO_COLOR"], "0")

    def test_silent_fixtures(self):
        for case, fault, response in [
            ("cancel", "ready", "ready"),
            ("release", "closed", "closed"),
            ("replace", "reopened", "reopened"),
            ("switch", "second", "ready"),
        ]:
            with self.subTest(fault=fault), self.assertRaisesRegex(TimeoutError, response):
                self.exercise(case, fault)

    def test_refuses_ambiguous_candidates(self):
        for fault in ("extra", "prefixed", "count", "missing_header", "wrong_pid"):
            with self.subTest(fault=fault), self.assertRaisesRegex(RuntimeError, "refusing confirmation"):
                self.exercise("confirmed", fault)

    def test_scanner_failures(self):
        with self.assertRaises(FileNotFoundError):
            self.exercise("cancel", "startup")
        with self.assertRaisesRegex(TimeoutError, "prompt"):
            self.exercise("cancel", "prompt")
        with self.assertRaises(subprocess.TimeoutExpired):
            self.exercise("cancel", "scan")

    def test_bad_replies(self):
        for fault, message in [("eof", "EOF"), ("wrong", "wrong")]:
            with self.subTest(fault=fault), self.assertRaisesRegex(RuntimeError, message):
                self.exercise("cancel", fault)
        child = Mock()
        child.stdout.readline.side_effect = OSError("read failed")
        with self.assertRaisesRegex(RuntimeError, "ready") as caught:
            driver.expect_line(child, b"ready")
        self.assertIsInstance(caught.exception.__cause__, OSError)


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        unittest.main(argv=[sys.argv[0]], verbosity=2)
    else:
        subprocess.run([sys.executable, "-B", __file__, "--worker"], timeout=45, check=True)
