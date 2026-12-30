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
probing again. A slot can be reused, so the scanner checks the current object.
The handle that already timed out is not itself queued for retry.

## When the target itself blocks

Reordering helps when the blocked handle belongs to an unrelated file.
When it belongs to the target, skipping it can hide the very process we want.
On the first stall of a read-only scan, if budget remains and the target has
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

An individual timeout can leave a gap even when enumeration finishes.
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
