"""Windows integration test: python tests/kill_revalidation.py path/to/locksmith.exe.

Only answers yes after seeing exactly the PID of a disposable fixture process.
Run without other scanners pointed at the temporary directory.
"""
import argparse
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
from contextlib import ExitStack
from pathlib import Path

from watches import pending_watches


RESPONSE_TIMEOUT = 5
PROMPT_TIMEOUT = 25
SCAN_TIMEOUT = 12
CLEANUP_TIMEOUT = 5
FSUTIL_TIMEOUT = 10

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


def stop(process):
    """Stop only a process started by this driver and reap it before closing pipes."""
    if process.poll() is None:
        process.kill()
    process.wait(timeout=CLEANUP_TIMEOUT)


def cleanup(process):
    """Close all parent pipe ends, even if stopping the child fails."""
    with ExitStack() as pipes:
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None:
                pipes.callback(pipe.close)
        stop(process)


def cancel_watchdog(timer):
    """Join the timer before the scanner's cleanup callback runs."""
    timer.cancel()
    timer.join(CLEANUP_TIMEOUT)
    if timer.is_alive():
        raise TimeoutError("Scanner watchdog did not stop")


def expect_line(child, expected):
    """Read one fixture response. Stop a silent child before joining its reader."""
    replies = queue.Queue(maxsize=1)
    stage = expected.decode("ascii")

    def read():
        try:
            line = child.stdout.readline()
        except Exception as error:
            replies.put(error)
        else:
            replies.put(line)

    reader = threading.Thread(target=read, name=f"fixture-{stage}", daemon=True)
    reader.start()
    try:
        try:
            reply = replies.get(timeout=RESPONSE_TIMEOUT)
        except queue.Empty:
            stop(child)
            raise TimeoutError(f"Fixture timed out waiting for {stage} after {RESPONSE_TIMEOUT}s") from None
        if isinstance(reply, Exception):
            raise RuntimeError(f"Failed to read fixture response for {stage}") from reply
        if not reply:
            raise RuntimeError(f"Fixture reached EOF waiting for {stage}")
        if reply.strip() != expected:
            raise RuntimeError(f"Expected fixture response {stage}, got {reply!r}")
    finally:
        reader.join(CLEANUP_TIMEOUT)
        if reader.is_alive():
            raise TimeoutError(f"Fixture reader for {stage} did not stop")


def verify_candidate(output, original):
    """Require the complete single-owner prompt before allowing a scripted answer."""
    prompt = (
        rb"Found 1 locker\(s\) in \d+\.\d{2}s:\n\n"
        rb"pid: (\d+)\nname: [^\r\n]+\npath: [^\r\n]+\n\n"
        rb"WARNING: Forcefully terminating these processes can cause data loss\.\n"
        rb"Proceed with termination\? \(y/N\): "
    )
    match = re.fullmatch(prompt, output.replace(b"\r\n", b"\n"))
    if not match or match[1] != str(original.pid).encode() or original.poll() is not None:
        raise RuntimeError("Unexpected candidate list, refusing confirmation")


def exercise(executable, case, root=None):
    """Run one confirmation scenario using only disposable file owners."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, ExitStack() as stack:
        target = Path(tmp) / "fixture.txt"
        target.touch()
        children = []

        def launch():
            child = subprocess.Popen(
                [sys.executable, "-c", CHILD, str(target)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
            stack.callback(cleanup, child)
            children.append(child)
            expect_line(child, b"ready")
            return child

        original = launch()
        scanner = subprocess.Popen(
            [executable, str(target), "--kill"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            # Keep the confirmation prompt plain for strict candidate verification.
            env={**os.environ, "CLICOLOR_FORCE": "0", "NO_COLOR": "1"},
        )
        stack.callback(cleanup, scanner)
        expired = threading.Event()

        def abort_prompt():
            expired.set()
            scanner.kill()

        watchdog = threading.Timer(PROMPT_TIMEOUT, abort_prompt)
        watchdog.start()
        try:
            output = bytearray()
            while not output.endswith(b"(y/N): "):
                byte = scanner.stdout.read(1)
                if not byte:
                    if expired.is_set():
                        raise TimeoutError(f"Scanner prompt timed out after {PROMPT_TIMEOUT}s")
                    raise RuntimeError((output, scanner.stderr.read()))
                output.extend(byte)
        finally:
            cancel_watchdog(watchdog)
        verify_candidate(output, original)
        if case in ("release", "exit", "switch", "replace"):
            original.stdin.write(b"close\n")
            original.stdin.flush()
            expect_line(original, b"closed")
        if case == "replace":
            target.rename(Path(tmp) / "old.txt")
            target.touch()
            original.stdin.write(b"reopen\n")
            original.stdin.flush()
            expect_line(original, b"reopened")
        elif case == "exit":
            original.stdin.write(b"exit\n")
            original.stdin.flush()
            original.wait(timeout=CLEANUP_TIMEOUT)
        elif case == "switch":
            launch()

        if case == "budget":
            # Only newly opened objects should consume the remaining budget.
            fresh = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            stack.enter_context(pending_watches(fresh, 9))

        answer = b"n\n" if case == "cancel" else b"y\n"
        try:
            out, err = scanner.communicate(answer, timeout=SCAN_TIMEOUT)
        except subprocess.TimeoutExpired:
            stop(scanner)
            # Finish the existing Windows pipe readers before closing the streams.
            scanner.communicate(timeout=CLEANUP_TIMEOUT)
            raise
        if case == "budget":
            assert original.poll() is None, "Incomplete revalidation must not terminate"
            assert scanner.returncode == 2, (out, err)
            return err
        if case == "replace":
            assert b"Target identity changed" in err, err
        if case == "confirmed":
            assert not err, err
            assert original.wait(timeout=CLEANUP_TIMEOUT) == 1 and b"successfully for 1" in out
        else:
            assert all(p.poll() is None for p in children if case != "exit")
        expected = 0 if case in ("cancel", "confirmed") else 1
        assert scanner.returncode == expected, (case, out, err)
        print(case, "passed")


def case_sensitive(executable):
    # Only change a new, empty fixture directory. Never confirm a termination here.
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["fsutil", "file", "setCaseSensitiveInfo", tmp, "enable"],
                       check=True, capture_output=True, timeout=FSUTIL_TIMEOUT)
        upper = Path(tmp) / "Report.txt"
        lower = Path(tmp) / "report.txt"
        upper.touch()
        lower.touch(exist_ok=False)
        with lower.open("rb"):
            for path, expected in [(upper, False), (lower, True)]:
                result = subprocess.run([executable, str(path), "--kill"], input=b"n\n",
                                        capture_output=True, timeout=SCAN_TIMEOUT)
                assert result.returncode == 0, result
                assert (f"pid: {os.getpid()}".encode() in result.stdout.splitlines()) == expected, result
    print("case-sensitive target passed")


def shared_budget(executable):
    # Nine unrelated directory watches leave fewer than nine stalls for
    # confirmation. The same nine must not be charged a second time.
    with tempfile.TemporaryDirectory() as root:
        with pending_watches(Path(root), 9):
            exercise(executable, "confirmed")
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
