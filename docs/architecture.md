# How Locksmith finds processes using a path

Locksmith answers a path-based question. For a file, it looks for that name.
For a directory, it also looks below it. A process using a file may allow
deletion or renaming, so a match alone cannot explain why an operation failed.

## Follow one scan

1. [The CLI](../src/cli.rs) opens the requested path once.
   [Target](../src/path_ext.rs) retains the handle and the resolved NT path.
   Workers receive a copy of the matching rules. A directory called `logs`
   matches `logs\today.txt` and excludes `logs-old\today.txt`.
2. [The handle scanner](../src/handle_ext.rs) reads a system handle snapshot.
   A table entry identifies a process and a handle slot. To learn the path,
   Locksmith duplicates the handle and queries the object it refers to.
3. [The module scan](../src/process_ext.rs) checks loaded executables and DLLs
   in processes that have no match yet. A loaded image can remain mapped
   after its original file handle closes.
4. The CLI combines matches by PID, sorts the list and reports scan coverage.
   A missing process name or image path does not erase a confirmed match.

## Why the scanner uses two passes

A synchronous directory watch can block a path query. With a single loop,
one unrelated watch could prevent the scanner from reaching the requested file.

The worker receives up to 64 handles at a time to reduce channel traffic.
It releases the batch lock before entering a potentially blocking call.
After about 200 ms on one handle, the scanner can take back completed results
and unstarted work. The old worker keeps its in-flight handle. A late reply
cannot modify the next batch.

Starting another worker for every blocked handle would accumulate threads.
The initial scan and confirmation share a limit of 16 stalls. At 200 ms each,
that allows roughly 3.2 seconds of stalled waits, plus ordinary scanning and
scheduling time. This is a tuning choice, not an end-to-end deadline.

After the first stall, a zero-time wait checks subsequent disk handles.
A nonsignaled handle may have pending I/O, so the scanner defers it without
charging the budget. If the probe fails, the normal query still runs.
The second pass takes a fresh snapshot and revisits deferred slots without
deferring again. A slot can be reused, so the scanner checks the current object.
The handle that already timed out is not itself queued for retry.

## When the target itself blocks

Reordering helps when the blocked handle belongs to an unrelated file.
When it belongs to the target, skipping it can hide the very process we want.
On the first stall or skipped blocked check in a read-only scan, if budget remains and the target has
one link, [the supplemental lookup](../src/file_holders.rs) asks Windows which
processes use the target via `FileProcessIdsUsingFileInformation` (class 47).

The lookup queries the original object, retains read-only process handles,
then queries a fresh open of the path. Both queries share one deadline.
Only live candidates present in both replies survive the path and identity
checks. On FAT32 and exFAT, the volume and file index can supplement path
checks when the full file ID is unavailable. This fallback is for display only.

Why query twice? The first reply contains only PIDs. If a holder exits before
we open its process handle, we may open an unrelated process with the same
PID. Checking that handle for liveness alone would accept the wrong process.
The second query excludes it if it does not use the file. This favors avoiding
false matches over keeping every initial match. A process that closes the file
between queries can drop out, and a failed second query discards the entire
supplemental result. Neither observation guarantees who holds the file later.
The [lookup tests](../src/file_holders.rs) cover missing and failed second replies.

Why keep the regular scan? The lookup cannot identify descendants of a
directory or distinguish two hard-link names for the same file. It may also
be unavailable. An empty reply does not establish that the path is unused.
A missed lookup deadline consumes one stall. An unsupported query does not.

### When the scan worker holds the last slot

With 15 blocked workers the remaining worker can finish a batch and still
hold the last slot while waiting for more work. A skipped handle can be
the only clue to a holder. If lookup reservation returns `WouldBlock`, defer
that lookup until both handle passes finish. Release the idle worker and
allow up to 5 ms for a slot to become available before one final reservation.
This short handoff avoids waiting indefinitely for a blocked worker.
The [last-slot regression](../src/handle_ext.rs) exercises this path.

At most one lookup job runs per scan. Empty replies, other startup errors
and timeouts are final. An interrupted scan or exhausted budget suppresses
the retry. A late lookup still has the 200 ms deadline and charges the same
stall budget on timeout. It may keep the final slot until Windows returns,
so the next scan can be incomplete. Termination never uses this path.

## What confirmation authorizes

Suppose the user sees A and B. While the prompt is open, A closes the file
and C opens it. Only B remains eligible, and its PID alone is insufficient.

- The original target stays open. The confirmation scan must verify the
  same NT path, volume and file ID. A replacement with the same name fails.
- The scan must still find the process. Locksmith compares the retained
  Windows process objects to guard against PID reuse. It reopens and checks
  the path again before requesting termination through the original handle.
- An incomplete confirmation scan stops termination. Supplemental PID lookup
  never runs in this mode. Individual process checks can still fail, and
  revalidation cannot make file use and termination atomic.

A blocked check skipped during confirmation supplies no evidence. If the
candidate still matches through another handle or module, normal identity
checks apply. Otherwise that candidate fails verification without preventing
other confirmed candidates from being terminated. The [confirmation tests](../tests/kill_revalidation.py)
exercise both repeated watches and new watches that exhaust the shared budget.

An individual timeout or skipped check can leave a gap even when enumeration finishes.
An empty result then carries a warning. If enumeration stops early, the CLI
reports an incomplete scan even with matches. See the [CLI contract](../README.md)
and [measured examples](benchmarks.md).

## Embedded scans

[The library](../src/lib.rs) and CLI share process discovery. The library
returns owned paths and PIDs. The CLI keeps native handles for confirmation.
Only the CLI interprets arguments, prints warnings and chooses exit codes.

An application can outlive many calls to `scan`. A fresh timeout budget per
call would let blocked threads accumulate. A second limit therefore caps live
[workers](../src/workers.rs) at 16 across calls in a single library instance.
A worker releases its slot when it returns, including after a timeout.
This limits resource growth but cannot guarantee progress if native calls
remain blocked. There is no overall deadline for the scan.

### Recognizing a pending query

Repeated scans of one blocked directory watch could otherwise consume all
16 slots. At timeout the scanner records the source slot and a weak reference
to the worker's duplicate in [StalledQueries](../src/handle_ext/stalled_queries.rs).
Each batch takes a weak snapshot. Upgrading a reference pins the duplicate
only during comparison. Finished workers leave no retained OS handle and
expired entries are pruned on the next registration or snapshot.

The source PID and handle value are hints. Only `CompareObjectHandles` on
live duplicates can establish a match. Separate opens of a path are distinct.
For other slots, comparing every pair is costly. When the file type index is
known, compare aliases on a nonsignaled disk handle or a failed zero-time
wait (for example, missing synchronization rights). Otherwise compare all
potential aliases. This filter can miss a signaled alias that later blocks,
so the worker cap still applies.

Each skipped check increments `skipped_blocked_handles`, including separate
aliases, without charging a stall or interrupting enumeration. A read-only
scan can attempt one eligible supplemental lookup across all skips and stalls.
A successful lookup does not erase the warning. The [library regression](../tests/stalled_library.rs)
exercises more aliases and scans than the worker limit.

### Excluding internal handles

Calls serialize before opening the target so they cannot report one another's
temporary opens. The scanner excludes its own target handle and outstanding
worker duplicates while still considering files opened by the application.
Host handles follow the same two passes as other candidates. Querying them
all immediately could exhaust the timeout budget before later matches.

Only passes that need host handles check worker duplicates before and after
taking a snapshot. A worker can close a handle whose number the application
then reuses. If the list changes, the scanner retries once. It keeps only
candidate PIDs and handle values from the first table so a failed retry
can still supply matches from other processes.

If the retry fails, the list changes again or a PID lookup is still active,
the scanner skips host handles and sets both `host_handles_skipped` and
`incomplete`. Loaded modules are still checked. A full worker pool leaves a partial report.
A system error starting the first worker counts as a handle-stage failure.
