"""Run on explicitly selected volumes, e.g. python tests/filesystems.py locksmith.exe D:/ E:/"""
import argparse
import ctypes as c
import os
from pathlib import Path
import subprocess
import tempfile
import msvcrt

from kill_revalidation import exercise
from watches import pending_watches

kernel = c.WinDLL("kernel32", use_last_error=True)


def identity(file):
    info = (c.c_ulonglong * 3)()
    handle = c.c_void_p(msvcrt.get_osfhandle(file.fileno()))
    if not kernel.GetFileInformationByHandleEx(handle, 18, info, c.sizeof(info)):
        return None, c.get_last_error()
    if bytes(info)[8:] in (bytes(16), bytes([255]) * 16):
        return None, "invalid"
    return bytes(info), 0


def stalled_directory(directory, scan, strict=False):
    with pending_watches(directory, 1):
        r = scan(directory)
        found = f"pid: {os.getpid()}".encode() in r.stdout.splitlines()
        assert r.returncode == 0 and (found or b"Warning: scan:" in r.stderr), r
        if strict and not found:
            raise AssertionError(f"Missing pending directory PID on {directory.anchor}: {r}")
        if found:
            assert not r.stderr, r
        with tempfile.TemporaryDirectory(dir=directory.parent) as sibling:
            empty = scan(Path(sibling))
            assert empty.returncode == 0 and not empty.stdout, empty
            assert b"Some checks timed out" in empty.stderr and b"No locker found" not in empty.stderr, empty
        print(directory.anchor, "pending directory found", found, r.stderr, flush=True)


def test_volume(exe, root, strict=False):
    def scan(path, kill=False):
        cmd = [exe, path] + (["--kill"] if kill else [])
        return subprocess.run(cmd, input=b"n\n", capture_output=True, timeout=12)

    with tempfile.TemporaryDirectory(prefix="locksmith-", dir=root) as tmp:
        stalled_directory(Path(tmp), scan, strict)
        target = Path(tmp) / "fixture.txt"
        other = Path(tmp) / "other.txt"
        other.touch()
        pid = f"pid: {os.getpid()}".encode()
        with target.open("wb") as f:
            key, error = identity(f)
            with target.open("rb") as second:
                assert identity(second)[0] == key
            with other.open("rb") as sibling:
                assert key is None or identity(sibling)[0] != key
            for path in [target, Path(tmp), other]:
                r = scan(path)
                assert r.returncode == 0 and (pid in r.stdout.splitlines()) == (path != other), r
            r = scan(target, True)
            print(root, "FileIdInfo", error, "scan OK, kill", r.returncode, r.stderr, flush=True)
            if key is None:
                assert r.returncode == 1 and b"FileIdInfo" in r.stderr and b"(y/N)" not in r.stdout
                return
            assert r.returncode == 0 and pid in r.stdout.splitlines(), r
        exercise(exe, "replace", tmp)
        exercise(exe, "confirmed", tmp)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe")
    parser.add_argument("volumes", nargs="+")
    parser.add_argument("--strict", action="store_true",
                        help="Require recovery of the pending directory PID on every selected volume")
    args = parser.parse_args()
    for volume in args.volumes:
        test_volume(Path(args.exe).resolve(strict=True), volume, args.strict)
