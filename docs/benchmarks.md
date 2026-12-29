# Scan measurements

These observations explain the [scan design](architecture.md). They describe
one Windows host. System-wide handle counts, permissions and background I/O
can change between runs, even with the same fixture.

## Run the benchmark

Use Windows with 64-bit Python 3.11 or later and an NTFS temporary directory.
Run from the repository root on a quiet machine, one driver at a time.
The [benchmark](../tests/benchmark.py) only runs read-only scans. It creates
temporary files, hard links and up to 100 synchronous directory watches.

```powershell
cargo build --release --locked
$exe = ".\target\release\locksmith.exe"
python tests/benchmark.py $exe
```

The default run uses the standard library. For the sampling configuration
used in the table, install psutil in a virtual environment and run:

```powershell
python -m venv target/bench-env
$python = ".\target\bench-env\Scripts\python.exe"
& $python -m pip install psutil==7.2.2
& $python tests/benchmark.py $exe --resources
```

Each CSV row summarizes one scenario. A PID mismatch or unexpected exit code
stops the run. Check the counts of incomplete scans (`exit_2`) and warnings
before comparing medians. Resource columns are blank without sampling.
Use the same driver and options for both binaries when comparing revisions.

## Release build at `ee67177`

Windows 11 Pro, x64 MSVC, NTFS, Rust 1.100.1. The binary was built from a
clean archive with `cargo build --release --locked`. All runs were read-only.
Times include launching the CLI and collecting its output. A single run is
shown as an observation, not a latency estimate.

| Target and added load | Runs | Median wall time | Expected PID set returned | Exit 2 |
| --- | ---: | ---: | ---: | ---: |
| Held file, no added handles | 12 | 375.4 ms | 12/12 | 0 |
| Held file, 5,000 unrelated handles | 12 | 425.8 ms | 12/12 | 0 |
| Watched directory, 1 pending watch | 3 | 503.5 ms | 3/3 | 0 |
| Watched directory, 100 pending watches | 3 | 473.6 ms | 3/3 | 0 |
| Held file, 1 unrelated watch | 1 | 629.1 ms | 1/1 | 0 |
| Held file, 100 unrelated watches | 1 | 3,642.4 ms | 1/1 | 1 |
| File opened after 100 watches in the same process, two hard-link names | 2 | 450.1 ms | 2/2 | 0 |
| Directory after all watches closed | 1 | 453.7 ms | 1/1 (empty) | 0 |

The 100 unrelated watches exhausted the stall budget. The expected holder
was visible, but the CLI could not rule out other matches. After the watches
closed, the empty scan still warned about individual timeouts. The warning
does not identify which handles stalled.

### Sampled resource use

| Workload | Threads | Handles | Private memory |
| --- | ---: | ---: | ---: |
| Held file | 5 | 349 | 13.28 MiB |
| Held file, 5,000 unrelated handles | 5 | 346 | 13.57 MiB |
| Watched directory, 100 pending watches | 6 | 378 | 13.42 MiB |
| Held file, 100 unrelated watches | 20 | 390 | 14.11 MiB |

These are the largest observed values for the CLI process, sampled about
every 15 ms. Short peaks can be missed. The first two rows used one separate
sampled run each. Watch tests included sampling in the timed runs.

## Why retain batching and deferral?

Earlier experiments used local variants of `af63d4c`. Compare variants
within each experiment only. The isolated measurements below exclude most
system handles and cannot be compared directly with the table above.
These historical variants are not shipped. Repeating the isolated comparison
requires restricting handle enumeration to the fixture process in both builds.

- **Batching.** With the handle scan restricted to the fixture process and
  5,000 extra handles, the median over 12 runs was 170.1 ms for batches and
  218.2 ms for one worker message per handle. Both found the expected holder.
- **Deferral.** A process started 100 directory watches before opening a
  file with two names. The normal scan found the holder in both runs.
  Removing deferral missed it in both runs and exhausted the budget.
  The second name prevented supplemental PID lookup from hiding the miss.

## Repeating the scenarios

The driver above adapts the original local harness. To recreate its workloads
independently, use the following fixtures.

1. Build the release binary on Windows. Use a temporary directory on NTFS.
   Keep a file open in a helper process. For the high handle count, open an
   unrelated file 500 times and duplicate its descriptors another 4,500 times.
2. Run `target\release\locksmith.exe <path>` in a separate process.
   Discard one warm-up per ordinary file workload. Record elapsed wall time,
   compare reported PIDs with the fixture, and record stderr and exit code.
3. For stalls, issue synchronous `ReadDirectoryChangesW` calls on separate
   directory handles, one thread per watch. Check that zero-time waits return
   `WAIT_TIMEOUT` before scanning. Query the watched directory and, separately,
   a held file outside it. Keep watches pending until each scan returns.
4. For the ordering test, create a second hard link before starting the helper.
   Open the queried name in the watcher process only after all watches are
   pending. Wake the watches with a directory change, join the threads, close
   the handles and repeat the directory query after release.

Keep aggregate results when sharing a run. Avoid publishing process lists,
machine names, absolute paths or raw system snapshots.

## Optional regression checks

Use a trusted local build. The following tests exercise `--kill` and are
separate from the read-only benchmark. Run without Python optimization
flags so assertions remain enabled.

```powershell
python tests/stalled_handles.py $exe
python tests/kill_revalidation.py $exe
python tests/filesystems.py $exe $env:TEMP --strict
```

- [Stalled handles](../tests/stalled_handles.py) checks timeouts, hard links
  and the prompt when the budget is exhausted. It never answers yes.
- [Revalidation](../tests/kill_revalidation.py) tests cancellation, changes
  during confirmation and the shared budget. Add `--case-sensitive` to try
  enabling case sensitivity in a fresh temporary directory using `fsutil`.
- [File systems](../tests/filesystems.py) accepts one or more writable
  directories on existing volumes. It creates temporary fixtures without
  formatting or mounting volumes. With `--strict`, a missed directory watcher
  fails the test even if the CLI warned that results might be incomplete.

The last two drivers can terminate a disposable Python child. They send
confirmation only when the displayed list contains exactly that child's PID.

Run `python -B tests/test_kill_revalidation.py` to check the driver itself.
It uses disposable Python processes and a simulated scanner to test missing
or invalid replies, startup failures, prompt timeouts and cleanup. Each
fixture response has a separate deadline. The test runner also limits the
whole suite to 45 seconds. No installed CLI or extra packages are required.
