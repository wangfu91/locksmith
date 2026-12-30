# How Locksmith finds processes using a path

Locksmith answers a path-based question. For a file, it looks for that name.
For a directory, it also looks below it. A process using a file may allow
deletion or renaming, so a match alone cannot explain why an operation failed.

## Follow one scan

1. [The CLI](../src/cli.rs) opens the requested path for the scan.
   [Target](../src/path_ext.rs) retains the handle and the resolved NT path.
   Workers receive a copy of the matching rules. A directory called `logs`
   matches `logs\today.txt` and excludes `logs-old\today.txt`.
2. [The handle scanner](../src/handle_ext.rs) reads a system handle snapshot.
   A table entry identifies a process and a handle slot. To learn the path,
   Locksmith duplicates the handle and queries the object it refers to.
3. [The module scan](../src/process_ext.rs) checks loaded executables and DLLs
   in processes that have no match yet. A loaded image can remain mapped
   after its original file handle closes.
4. [Discovery](../src/discovery.rs) combines the evidence by PID and keeps
   native process handles for confirmation. The CLI sorts the list and
   reports scan coverage. Missing image metadata cannot erase a match.

### Why exclude the scanner?

A command opens its own target, loads its own executable and DLLs, and may
hold duplicates in workers. Reporting those would make Locksmith appear to
be using the very file it was asked to investigate. The handle scanner uses
the target handle to identify the file type index, then excludes the scanner's
PID from both passes. Module enumeration and supplemental lookup also exclude
that PID. Other processes, including another copy of Locksmith, remain
eligible. The [CLI tests](../tests/cli.rs) check this distinction by opening
the scanner's executable in a separate process.

Each invocation owns a single `ScanSession`. A confirmation scan reuses
it. Excluding the entire scanner PID means there is no need to track
individual internal handles as workers open and close them. See the
[CLI-only measurements](benchmarks.md#cli-only-comparison) for a comparison
with the earlier scan design.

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
scheduling time. The scan has no overall deadline.

A separate [worker limit](../src/workers.rs) caps live scan and lookup jobs
at 16 per command. A worker can still be finishing when confirmation starts.
Each job reserves a slot before thread creation and releases it only on
return or startup failure. Running out of slots interrupts the handle scan.
A system error starting the first worker counts as a handle-stage failure.

After the first stall, a zero-time wait checks subsequent disk handles.
A nonsignaled handle may have pending I/O, so the scanner defers it without
charging the budget. If the probe fails, the normal query still runs.
The second pass takes a fresh snapshot and revisits deferred slots without
deferring again. A slot can be reused, so the scanner checks the current object.
The handle that already timed out is not itself queued for retry.

### Recognizing a pending query

Several handles can refer to one blocked directory watch. Confirmation
can also encounter the same watch again. Charging each occurrence could
exhaust the budget before reaching an unrelated file.

On timeout the scanner records the source slot and a weak reference to the
worker's duplicate in [StalledQueries](../src/handle_ext/stalled_queries.rs).
Only the scanner updates this list. It removes expired entries and sends
each batch a weak snapshot. An object comparison pins the old duplicate
only for the duration of the comparison. A finished worker leaves no
handle open in the list.

The source PID and handle value are hints. Only `CompareObjectHandles` on
live duplicates can establish a match. Separate opens of a path are distinct.
For other slots, comparing every pair is costly. When the file type index is
known, compare aliases on a nonsignaled disk handle or a failed zero-time
wait (for example, missing synchronization rights). Otherwise compare all
potential aliases. This filter can miss a signaled alias that later blocks,
so the worker cap still applies.

Skipping a known pending object costs no stall. It can still leave a gap
in the result. The [blocked handle tests](../tests/stalled_handles.py)
exercise more aliases than the timeout budget. The
[confirmation tests](../tests/kill_revalidation.py) check that only new
watches consume the remaining budget.

## When the target itself blocks

Reordering helps when the blocked handle belongs to an unrelated file.
When it belongs to the target, skipping it can hide the very process we want.
On the first stalled handle in a read-only scan, [the supplemental lookup](../src/file_holders.rs)
asks Windows which processes use the target via
`FileProcessIdsUsingFileInformation` (class 47). This requires a single
link and remaining timeout budget.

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

### Why only one lookup job?

A read-only command starts with no pending queries. It can recognize a
blocked alias only after the first stall, when it has already had its
chance to start the lookup. A fresh command cannot inherit busy workers.
The only second scan is for `--kill`, which never uses PID-only evidence.
A failed lookup adds no matches and does not trigger a retry.
The [scan tests](../src/handle_ext.rs) check the one-attempt rule, the
shared budget, hard links and termination.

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
other confirmed candidates from being terminated. The
[confirmation tests](../tests/kill_revalidation.py) cover cancellation,
replacement, owner changes and incomplete scans.

An individual timeout or skipped check can leave a gap even when enumeration finishes.
An empty result then carries a warning. If enumeration stops early, the CLI
reports an incomplete scan even with matches. See the [CLI contract](../README.md)
and [measured examples](benchmarks.md).
