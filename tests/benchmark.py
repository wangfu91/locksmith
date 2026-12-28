"""Measure the release CLI on Windows using temporary NTFS fixtures."""
import argparse
import csv
import multiprocessing as mp
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from watches import pending_watches


def watch_child(directory, count, ready, stop):
    with pending_watches(directory, count):
        ready.set()
        if not stop.wait(120):
            raise TimeoutError("Parent failed to stop the watches")


@contextmanager
def watcher(directory, count):
    # A different process must hold the unrelated file. Otherwise finding
    # its PID lets the scanner skip the remaining watches in this process.
    ready, stop = mp.Event(), mp.Event()
    child = mp.Process(target=watch_child, args=(directory, count, ready, stop))
    child.start()
    try:
        if not ready.wait(10):
            raise RuntimeError("Watch helper did not start")
        yield child.pid
    finally:
        stop.set()
        child.join(10)
        if child.is_alive():
            child.kill()
            child.join()
        if child.exitcode:
            raise RuntimeError("Watch helper failed")


def measure(exe, target, expected, sample):
    peaks = [0, 0, 0]
    if sample:
        import psutil

    start = time.perf_counter()
    with subprocess.Popen(
        [exe, target], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as child:
        try:
            if sample:
                try:
                    process = psutil.Process(child.pid)
                    while child.poll() is None and time.perf_counter() - start < 15:
                        values = process.num_threads(), process.num_handles(), process.memory_info().private
                        peaks = list(map(max, peaks, values))
                        time.sleep(0.015)
                except psutil.NoSuchProcess:
                    pass
            out, err = child.communicate(timeout=max(0.1, 15 - (time.perf_counter() - start)))
        except BaseException:
            child.kill()
            child.communicate()
            raise
    elapsed = (time.perf_counter() - start) * 1000
    pids = sorted(int(x) for x in re.findall(rb"(?m)^pid: (\d+)\r?$", out))
    if pids != expected or child.returncode not in (0, 2):
        raise RuntimeError(f"Unexpected matches or exit status for {target.name}: "
                           f"expected {len(expected)}, got {len(pids)}, exit {child.returncode}")
    warning = b"Warning:" in err
    if child.returncode == 2 and not warning:
        raise RuntimeError("Incomplete scan without warning")
    return elapsed, child.returncode == 2, warning, peaks


def run(exe, root, resources):
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["case", "runs", "median_ms", "exit_2", "warnings",
                     "max_threads", "max_handles", "max_private_MiB"])

    def report(label, rows, resource_sample=None):
        times, partial, warnings, samples = zip(*rows)
        peaks = ["", "", ""]
        if resources:
            if resource_sample:
                samples = [resource_sample[3]]
            threads, handles, private = map(max, zip(*samples))
            peaks = [threads, handles, round(private / 1048576, 2)]
        writer.writerow([label, len(rows), round(statistics.median(times), 1),
                         sum(partial), sum(warnings), *peaks])
        sys.stdout.flush()

    held, idle = root / "held", root / "idle"
    idle.touch()
    os.link(idle, root / "alias")
    owner = [os.getpid()]
    with held.open("wb"):
        for count in (0, 5000):
            with ExitStack() as stack:
                if count:
                    files = [stack.enter_context(idle.open("rb")) for _ in range(500)]
                    for _ in range(4500):
                        stack.callback(os.close, os.dup(files[0].fileno()))
                measure(exe, held, owner, False)
                rows = [measure(exe, held, owner, False) for _ in range(12)]
                sample = measure(exe, held, owner, True) if resources else None
                report(f"ordinary-{count}", rows, sample)

        for count in (1, 100):
            directory = root / f"watch-{count}"
            directory.mkdir()
            with watcher(directory, count) as pid:
                report(f"direct-{count}", [measure(exe, directory, [pid], resources) for _ in range(3)])
                report(f"unrelated-{count}", [measure(exe, held, owner, resources)])

    rows = []
    for trial in range(2):
        late = root / f"late-{trial}"
        late.mkdir()
        with pending_watches(late, 100), idle.open("rb"):
            rows.append(measure(exe, idle, owner, resources))
    report("late-hardlink", rows)
    report("released", [measure(exe, root / "watch-100", [], resources)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--resources", action="store_true", help="Sample via psutil every 15 ms")
    args = parser.parse_args()
    if args.resources:
        try:
            import psutil
        except ImportError:
            parser.error("Install psutil to use --resources")
    with tempfile.TemporaryDirectory() as tmp:
        run(args.exe.resolve(strict=True), Path(tmp), args.resources)
