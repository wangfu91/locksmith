"""Windows integration test: python tests/kill_revalidation.py path/to/locksmith.exe.

Only answers yes after seeing exactly the PID of a disposable fixture process.
Run without other scanners pointed at the temporary directory.
"""
import argparse
import re
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from watches import pending_watches


CHILD = """
import sys
file = open(sys.argv[1], "rb")
print("ready", flush=True)
input()
file.close()
print("closed", flush=True)
if input() == "reopen":
    file = open(sys.argv[1], "rb")
    print("reopened", flush=True)
    input()
"""


def exercise(executable, case, root=None):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        target = Path(tmp) / "fixture.txt"
        target.touch()
        children = []

        def launch():
            child = subprocess.Popen(
                [sys.executable, "-c", CHILD, str(target)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
            children.append(child)
            if child.stdout.readline().strip() != b"ready":
                raise RuntimeError("Fixture failed")
            return child

        original = launch()
        scanner = subprocess.Popen(
            [executable, str(target), "--kill"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        watchdog = threading.Timer(25, scanner.kill)
        watchdog.start()
        try:
            output = bytearray()
            while not output.endswith(b"(y/N): "):
                byte = scanner.stdout.read(1)
                if not byte:
                    raise RuntimeError((output, scanner.stderr.read()))
                output.extend(byte)
            if re.findall(rb"pid: (\d+)", output) != [str(original.pid).encode()]:
                raise RuntimeError("Unexpected candidate list, refusing confirmation")
            if case in ("release", "exit", "switch", "replace"):
                original.stdin.write(b"close\n")
                original.stdin.flush()
                if original.stdout.readline().strip() != b"closed":
                    raise RuntimeError("Fixture did not release file")
            if case == "replace":
                target.rename(Path(tmp) / "old.txt")
                target.touch()
                original.stdin.write(b"reopen\n")
                original.stdin.flush()
                if original.stdout.readline().strip() != b"reopened":
                    raise RuntimeError("Could not reopen replacement")
            elif case == "exit":
                original.communicate(b"exit\n", timeout=3)
            elif case == "switch":
                launch()

            answer = b"n\n" if case == "cancel" else b"y\n"
            out, err = scanner.communicate(answer, timeout=12)
            if case == "budget":
                assert original.poll() is None, "Incomplete revalidation must not terminate"
                assert scanner.returncode == 2, (out, err)
                return err
            if case == "replace":
                assert b"Target identity changed" in err, err
            if case == "confirmed":
                assert original.wait(timeout=3) == 1 and b"successfully for 1" in out
            else:
                assert all(p.poll() is None for p in children if case != "exit")
            expected = 0 if case in ("cancel", "confirmed") else 1
            assert scanner.returncode == expected, (case, out, err)
            print(case, "passed")
        finally:
            watchdog.cancel()
            if scanner.poll() is None:
                scanner.kill()
                scanner.wait()
            for child in children:
                if child.poll() is None:
                    child.communicate(b"\n\n", timeout=5)


def case_sensitive(executable):
    # Only change a new, empty fixture directory. Never confirm a termination here.
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["fsutil", "file", "setCaseSensitiveInfo", tmp, "enable"],
                       check=True, capture_output=True)
        upper = Path(tmp) / "Report.txt"
        lower = Path(tmp) / "report.txt"
        upper.touch()
        lower.touch(exist_ok=False)
        with lower.open("rb"):
            for path, expected in [(upper, False), (lower, True)]:
                result = subprocess.run([executable, str(path), "--kill"], input=b"n\n",
                                        capture_output=True, timeout=12)
                assert result.returncode == 0, result
                assert (f"pid: {os.getpid()}".encode() in result.stdout.splitlines()) == expected, result
    print("case-sensitive target passed")


def shared_budget(executable):
    # Nine unrelated directory watches leave fewer than nine stalls for
    # confirmation. A per-scan budget would incorrectly allow termination.
    with tempfile.TemporaryDirectory() as root:
        with pending_watches(Path(root), 9):
            err = exercise(executable, "budget")
            assert b"Warning: scan:" not in err, err
            match = re.search(rb"Warning: confirmation: Scan stopped at the timeout limit \((\d+) timeouts", err)
            assert match and 1 <= int(match[1]) <= 7, err
            print("shared budget passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--case-sensitive", action="store_true")
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    for scenario in ("cancel", "release", "exit", "switch", "replace", "confirmed"):
        exercise(exe, scenario)
    shared_budget(exe)
    if args.case_sensitive:
        case_sensitive(exe)
