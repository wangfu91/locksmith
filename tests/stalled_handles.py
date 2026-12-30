"""Manual Windows regression: python tests/stalled_handles.py path/to/locksmith.exe"""
import ctypes as c
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import argparse
import tempfile

from watches import kernel, pending_watches


def check_aliases(exe, tmp):
    """More aliases than the stall limit must not exhaust a single scan."""
    directory = Path(tmp) / "aliases"
    directory.mkdir()
    with pending_watches(directory, 1) as (watch,), ExitStack() as copies:
        current = c.c_void_p(-1)  # Current process pseudo-handle.
        for _ in range(17):
            alias = c.c_void_p()
            if not kernel.DuplicateHandle(current, watch, current, c.byref(alias),
                                          0, False, 2):  # DUPLICATE_SAME_ACCESS
                raise c.WinError(c.get_last_error())
            copies.callback(kernel.CloseHandle, alias)
        # Disable supplemental matches via --kill. Only answer no.
        result = subprocess.run([exe, directory, "--kill"], input=b"n\n",
                                capture_output=True, timeout=12)
        assert result.returncode == 0 and not result.stdout, result
        assert b"timed out or were skipped" in result.stderr, result
        assert b"No locker found" not in result.stderr, result


def check(exe, tmp):
    directory = Path(tmp) / "watch"
    directory.mkdir()
    with pending_watches(directory, 100):
        def scan(path, *args):
            result = subprocess.run([exe, path, *args], input=b"n\n",
                                    capture_output=True, timeout=12)
            assert result.returncode in (0, 2), result.stderr
            return result

        pid = f"pid: {os.getpid()}".encode()
        # Class 47 can recover the direct target on local NTFS. PID-only
        # evidence must never make a process a termination candidate.
        direct = scan(directory)
        assert pid in direct.stdout.splitlines(), direct
        assert direct.returncode == 0, direct
        assert not direct.stderr, direct
        kill = scan(directory, "--kill")
        assert pid not in kill.stdout.splitlines(), kill
        assert kill.returncode == 2, kill
        assert b"Scan stopped at the timeout limit (16 timeouts in this scan)" in kill.stderr
        assert b"Proceed with termination" not in kill.stdout

        # Even with a positive module match the exhausted budget must
        # prevent a confirmation prompt. scan() supplies only a negative answer.
        # Store Python's sys.executable can be an app execution alias.
        image = c.create_unicode_buffer(32768)
        if not kernel.GetModuleFileNameW(None, image, len(image)):
            raise c.WinError(c.get_last_error())
        exhausted = scan(image.value, "--kill")
        assert exhausted.returncode == 2 and pid in exhausted.stdout.splitlines(), exhausted
        assert b"Cannot revalidate" in exhausted.stderr and b"(y/N)" not in exhausted.stdout, exhausted

        target = Path(tmp) / "held.txt"
        with target.open("wb"):
            result = scan(target)
            assert pid in result.stdout.splitlines(), result
            assert result.returncode == 0 and not result.stderr
            alias = Path(tmp) / "alias.txt"
            os.link(target, alias)
            other = scan(alias)
            assert pid not in other.stdout.splitlines(), other
            assert pid in scan(target).stdout.splitlines()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exe = args.exe.resolve(strict=True)
        check_aliases(exe, tmp)
        check(exe, tmp)
    print("Stalled handle checks passed")
