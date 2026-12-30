mod stalled_queries;

use stalled_queries::{StalledQueries, StalledQuery};
use std::{collections::HashMap, ffi::c_void, path::PathBuf, rc::Rc};

use anyhow::{anyhow, ensure};
use std::{
    collections::{HashSet, VecDeque},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};
use windows::{
    Wdk::{
        Foundation::{OBJECT_INFORMATION_CLASS, OBJECT_NAME_INFORMATION, ObjectTypeInformation},
        System::SystemInformation::SYSTEM_INFORMATION_CLASS,
    },
    Win32::{
        Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, WAIT_FAILED, WAIT_TIMEOUT},
        Storage::FileSystem::{FILE_TYPE_DISK, GetFileType},
        System::{
            Threading::{
                GetCurrentProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
                WaitForSingleObject,
            },
            WindowsProgramming::PUBLIC_OBJECT_TYPE_INFORMATION,
        },
    },
    core::Owned,
};

use crate::string_ext;
use crate::{
    file_holders::Lookup,
    nt_ext,
    path_ext::{Matcher, ScanMode, Target},
    process_ext::Process,
    workers::WorkerLimit,
};

/// Matches and coverage of one handle scan. A timed-out query can leave a gap
/// even when the scan reaches the end of the handle table.
#[derive(Default)]
pub struct HandleScan {
    pub processes: HashMap<u32, Rc<Process>>,
    /// Counts stalled handle queries only. The optional PID lookup is tracked separately.
    pub timeouts: usize,
    pub lookup_timeout: bool,
    /// Known pending object checks omitted across both passes.
    pub skipped_blocked_handles: usize,
    pub interrupted: bool,
    /// A stage failure can occur after the snapshot has already exposed a coverage gap.
    pub error: Option<anyhow::Error>,
    /// A matching handle could not be verified for termination.
    pub unverified: bool,
}

impl HandleScan {
    /// Records completed work even if the worker stalled or disconnected.
    fn merge_batch(
        &mut self,
        outcome: &mut BatchOutcome,
        deferred: &mut HashSet<HandleSlot>,
        cache: &ProcessCache,
    ) {
        self.unverified |= outcome.unverified;
        self.skipped_blocked_handles += outcome.skipped_blocked_handles;
        deferred.extend(outcome.deferred.drain(..));
        for pid in outcome.results.drain(..) {
            let process = cache
                .get(&pid)
                .and_then(Option::as_ref)
                .expect("every dispatched duplicate has a retained source process");
            self.processes.insert(pid, Rc::clone(process));
        }
    }

    /// Distinguishes initial startup errors from interruptions after a stall or a full pool.
    fn start_failed(mut self, error: std::io::Error) -> Self {
        // Only a stall can require a replacement worker. Preserve prior results.
        if self.timeouts == 0 && error.kind() != std::io::ErrorKind::WouldBlock {
            self.error = Some(error.into());
        } else {
            self.interrupted = true;
        }
        self
    }

    /// Only the first stall can trigger a lookup. A read-only CLI scan starts
    /// with no pending objects, so a skipped alias always follows that stall.
    /// Termination requires direct evidence and never uses PID-only matches.
    fn record_stall(
        &mut self,
        session: &mut ScanSession,
        target: &Target,
        lookup: impl FnOnce(&WorkerLimit) -> Lookup,
    ) {
        self.timeouts += 1;
        session.charge();
        if self.timeouts == 1
            && !session.exhausted()
            && target.scan_mode().allows_supplemental_lookup()
            && target.single_link
        {
            match lookup(&session.workers) {
                Lookup::TimedOut => {
                    session.charge();
                    self.lookup_timeout = true;
                }
                Lookup::Finished(processes) => {
                    for process in processes {
                        self.processes
                            .entry(process.pid)
                            .or_insert_with(|| Rc::new(process));
                    }
                }
            }
        }
        self.interrupted |= session.exhausted();
    }
}

/// One CLI invocation, including any confirmation scan. A repeated handle
/// can be skipped while its first query is still pending.
#[derive(Default)]
pub(crate) struct ScanSession {
    timeouts_used: usize,
    stalled_queries: StalledQueries,
    workers: WorkerLimit,
}

impl ScanSession {
    /// The initial scan and confirmation share the same timeout budget.
    pub(crate) fn exhausted(&self) -> bool {
        self.timeouts_used >= SCAN_LIMIT
    }

    /// Count a real timeout even if the worker finishes later.
    fn charge(&mut self) {
        self.timeouts_used += 1;
    }
}

/// After the first stall, the initial pass defers handles that may have pending I/O.
/// The second pass revisits those slots in a fresh snapshot without probing again.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Initial,
    Deferred,
}

/// Candidate slots and whether the snapshot identified the file object type.
struct FileSnapshot {
    slots: Vec<HandleSlot>,
    /// Whether the snapshot was filtered using the File object type index.
    known_file_type: bool,
}

/// Read one system handle table and collect candidates for this scan pass.
fn file_snapshot(target_value: usize) -> anyhow::Result<FileSnapshot> {
    const SYSTEM_EXTENDED_HANDLE_INFORMATION: SYSTEM_INFORMATION_CLASS =
        SYSTEM_INFORMATION_CLASS(64);
    let buffer = nt_ext::nt_query_information_loop(SYSTEM_EXTENDED_HANDLE_INFORMATION)?;
    let entries = handle_entries(&buffer)?;
    collect_file_candidates(entries, std::process::id() as usize, target_value)
}

/// Identify the File type from the scanner's target before excluding all its handles.
/// If the sample is missing or its type index is zero, keep all external candidates
/// so workers can check their types individually.
fn collect_file_candidates(
    entries: impl Iterator<Item = SystemHandleTableEntryInfoEx> + Clone,
    scanner_pid: usize,
    target_value: usize,
) -> anyhow::Result<FileSnapshot> {
    let file_type = file_object_type(entries.clone(), scanner_pid, target_value);
    let mut slots = Vec::new();
    for entry in entries {
        if entry.unique_process_id == scanner_pid || !is_file_candidate(entry, file_type) {
            continue;
        }
        if let Ok(pid) = u32::try_from(entry.unique_process_id) {
            slots.try_reserve(1)?;
            slots.push((pid, entry.handle_value));
        }
    }
    Ok(FileSnapshot {
        slots,
        known_file_type: file_type.is_some(),
    })
}

/// Find processes with handles matching the target. A read-only scan may also
/// use the target itself to recover matches missed by a stalled query.
pub fn enum_handles(target: &Target, session: &mut ScanSession) -> HandleScan {
    if session.exhausted() {
        return HandleScan {
            interrupted: true,
            ..Default::default()
        };
    }
    let target_value = target.handle().0 as usize;
    let mut cache = ProcessCache::new();
    let mut worker = None;
    let mut scan = HandleScan::default();
    // These keys only filter a fresh snapshot. Duplicate from the retained
    // process and check the current object, even when a slot was reused.
    let mut deferred = HashSet::new();
    for pass in [Pass::Initial, Pass::Deferred] {
        if pass == Pass::Deferred
            && deferred
                .iter()
                .all(|(pid, _)| scan.processes.contains_key(pid))
        {
            break;
        }
        let snapshot = match file_snapshot(target_value) {
            Ok(result) => result,
            Err(error) if pass == Pass::Initial => {
                scan.error = Some(error);
                return scan;
            }
            Err(_) => {
                scan.interrupted = true;
                break;
            }
        };
        let mut batcher = HandleBatcher {
            entries: snapshot.slots.into_iter(),
            pass,
            mode: target.scan_mode(),
            reclaimed: Pending::new(),
        };
        while let Some(pending) = batcher.next_batch(&scan, &deferred, &mut cache) {
            let active = match Worker::get_or_start(
                &mut worker,
                &session.workers,
                snapshot.known_file_type,
                &target.matcher,
            ) {
                Ok(active) => active,
                Err(error) => return scan.start_failed(error),
            };
            let probe = pass == Pass::Initial && scan.timeouts > 0;
            let mut outcome = active.run(pending, probe, &mut session.stalled_queries);
            scan.merge_batch(&mut outcome, &mut deferred, &cache);
            match outcome.status {
                BatchStatus::Completed => {}
                BatchStatus::Stalled => {
                    worker = None;
                    scan.record_stall(session, target, |workers| {
                        crate::file_holders::lookup(target, TIMEOUT, workers)
                    });
                    if scan.interrupted {
                        return scan;
                    }
                }
                BatchStatus::Failed => {
                    scan.interrupted = true;
                    return scan;
                }
            }
            batcher.reclaimed = outcome.pending;
        }
    }
    scan
}

/// Maximum handles per dispatch. Batching reduces channel traffic.
const BATCH_SIZE: usize = 64;
/// Maximum stalls per invocation, including a timed-out PID lookup.
pub(crate) const SCAN_LIMIT: usize = 16;
/// Wait allowance for one in-flight handle or one complete PID lookup.
const TIMEOUT: Duration = Duration::from_millis(200);
/// A slot in a process's handle table, identified by PID and handle value.
/// The same slot may refer to a different object when reused.
type HandleSlot = (u32, usize);
/// Duplicated handles waiting for a worker, in dispatch order.
type Pending = VecDeque<(HandleSlot, OwnedHandle)>;

/// Retains the same source process across both passes. `None` caches a failed open.
type ProcessCache = HashMap<u32, Option<Rc<Process>>>;

/// Walks one snapshot, dispatching reclaimed duplicates before opening more handles.
struct HandleBatcher {
    entries: std::vec::IntoIter<HandleSlot>,
    pass: Pass,
    mode: ScanMode,
    reclaimed: Pending,
}

impl HandleBatcher {
    /// Skips matched processes and slots not requested on the second pass.
    fn should_exclude(
        &self,
        slot: HandleSlot,
        scan: &HandleScan,
        deferred: &HashSet<HandleSlot>,
    ) -> bool {
        scan.processes.contains_key(&slot.0)
            || (self.pass == Pass::Deferred && !deferred.contains(&slot))
    }

    /// Retries unstarted work after removing newly matched PIDs, including lookup hits.
    /// A fresh batch counts only successful duplicates toward the size limit.
    fn next_batch(
        &mut self,
        scan: &HandleScan,
        deferred: &HashSet<HandleSlot>,
        cache: &mut ProcessCache,
    ) -> Option<Pending> {
        let mut pending = std::mem::take(&mut self.reclaimed);
        pending.retain(|((pid, _), _)| !scan.processes.contains_key(pid));
        if !pending.is_empty() {
            return Some(pending);
        }

        while let Some(slot @ (pid, value)) = self.entries.next() {
            if self.should_exclude(slot, scan, deferred) {
                continue;
            }
            let Some(process) = cached_process(cache, pid, self.mode) else {
                continue;
            };
            if let Ok(handle) = duplicate_handle(value, &process) {
                pending.push_back((slot, handle));
                if pending.len() == BATCH_SIZE {
                    break;
                }
            }
        }
        (!pending.is_empty()).then_some(pending)
    }
}

/// Tracks the deadline and identity of the same operation under the batch lock.
struct InFlightQuery {
    started_at: Instant,
    query: StalledQuery,
}

/// Progress shared with the worker. On timeout the scanner recovers completed
/// results and pending handles while the worker keeps the in-flight handle.
#[derive(Default)]
struct Batch {
    /// Weak references to pending queries from earlier batches or the initial scan.
    stalled: Vec<StalledQuery>,
    skipped_blocked_handles: usize,
    pending: Pending,
    probe: bool,
    deferred: Vec<HandleSlot>,
    current: Option<InFlightQuery>,
    results: Vec<u32>,
    unverified: bool,
}

impl Batch {
    /// Moves completed and unstarted work to the scanner. The worker owns any in-flight handle.
    fn into_outcome(self, status: BatchStatus) -> BatchOutcome {
        BatchOutcome {
            skipped_blocked_handles: self.skipped_blocked_handles,
            status,
            pending: self.pending,
            deferred: self.deferred,
            results: self.results,
            unverified: self.unverified,
        }
    }
}

/// Why the scanner stopped waiting for a batch.
#[derive(Debug, PartialEq, Eq)]
enum BatchStatus {
    /// The worker acknowledged completion.
    Completed,
    /// One handle reached its time limit and remains with the retiring worker.
    Stalled,
    /// Dispatch failed, the worker disconnected or progress could not be confirmed.
    Failed,
}

/// Work recovered by the scanner, isolated from any late worker updates.
struct BatchOutcome {
    skipped_blocked_handles: usize,
    status: BatchStatus,
    pending: Pending,
    deferred: Vec<HandleSlot>,
    results: Vec<u32>,
    unverified: bool,
}

/// Runs potentially blocking queries off the scanning thread. Retiring a worker
/// stops the scanner from waiting but cannot cancel a native call in progress.
struct Worker {
    jobs: mpsc::Sender<Arc<Mutex<Batch>>>,
    done: mpsc::Receiver<()>,
}

impl Worker {
    /// Reuses the live worker across passes. Only a new worker captures the snapshot's type hint.
    fn get_or_start<'a>(
        worker: &'a mut Option<Self>,
        workers: &WorkerLimit,
        known_file_type: bool,
        matcher: &Matcher,
    ) -> std::io::Result<&'a Self> {
        match worker {
            Some(active) => Ok(active),
            None => Ok(worker.insert(Self::start(workers, known_file_type, matcher.clone())?)),
        }
    }

    /// Starts a worker that processes one batch at a time outside the scanner thread.
    fn start(
        workers: &WorkerLimit,
        known_file_type: bool,
        matcher: Matcher,
    ) -> std::io::Result<Self> {
        let (jobs, rx) = mpsc::channel::<Arc<Mutex<Batch>>>();
        let (tx, done) = mpsc::channel();
        workers.spawn(move || {
            for job in rx {
                let mut batch = job.lock().unwrap();
                let stalled = std::mem::take(&mut batch.stalled);
                while let Some((slot @ (pid, _), handle)) = batch.pending.pop_front() {
                    // Closing a skipped duplicate also happens outside the lock.
                    let handle = Arc::new(handle);
                    batch.current = Some(InFlightQuery {
                        started_at: Instant::now(),
                        query: StalledQuery::new(slot, &handle),
                    });
                    let skip = batch.results.contains(&pid);
                    let probe = batch.probe;
                    drop(batch);
                    let result = if skip {
                        Ok(Query::Skip)
                    } else {
                        query(slot, &handle, &stalled, known_file_type, probe, &matcher)
                    };
                    drop(handle);
                    batch = job.lock().unwrap();
                    match result {
                        Ok(Query::Match) => batch.results.push(pid),
                        Ok(Query::Unverified) => batch.unverified = true,
                        Ok(Query::Blocked) => batch.skipped_blocked_handles += 1,
                        Ok(Query::Defer) => batch.deferred.push(slot),
                        _ => {}
                    }
                    batch.current = None;
                }
                drop(batch);
                if tx.send(()).is_err() {
                    break;
                }
            }
        })?;
        Ok(Self { jobs, done })
    }

    /// Dispatches a batch and returns its recoverable work even if dispatch fails.
    fn run(&self, pending: Pending, probe: bool, stalled: &mut StalledQueries) -> BatchOutcome {
        let job = Arc::new(Mutex::new(Batch {
            stalled: stalled.snapshot(),
            pending,
            probe,
            ..Default::default()
        }));
        if self.jobs.send(job.clone()).is_err() {
            return std::mem::take(&mut *job.lock().unwrap()).into_outcome(BatchStatus::Failed);
        }
        Self::wait_for_batch(&job, stalled, |wait| self.done.recv_timeout(wait))
    }

    /// Detaches progress under the batch lock and records only an in-flight timeout.
    fn wait_for_batch(
        job: &Mutex<Batch>,
        stalled: &mut StalledQueries,
        mut receive: impl FnMut(Duration) -> Result<(), mpsc::RecvTimeoutError>,
    ) -> BatchOutcome {
        let mut wait = TIMEOUT;
        let status = loop {
            match receive(wait) {
                Ok(()) => break BatchStatus::Completed,
                Err(mpsc::RecvTimeoutError::Disconnected) => break BatchStatus::Failed,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            let mut batch = job.lock().unwrap();
            if let Some(current) = &batch.current {
                wait = TIMEOUT.saturating_sub(current.started_at.elapsed());
                if !wait.is_zero() {
                    continue;
                }
            }
            // A late reply can only update the empty batch left with the worker.
            let mut retired = std::mem::take(&mut *batch);
            drop(batch);
            let status = if let Some(current) = retired.current.take() {
                stalled.register(current.query);
                BatchStatus::Stalled
            } else if !retired.pending.is_empty() {
                BatchStatus::Failed
            } else if receive(TIMEOUT).is_ok() {
                // The worker released the lock before sending its completion notice.
                BatchStatus::Completed
            } else {
                BatchStatus::Failed
            };
            return retired.into_outcome(status);
        };
        std::mem::take(&mut *job.lock().unwrap()).into_outcome(status)
    }
}

/// Caches the open result for each PID after trying the preferred and fallback rights.
fn cached_process(cache: &mut ProcessCache, pid: u32, mode: ScanMode) -> Option<Rc<Process>> {
    cache
        .entry(pid)
        .or_insert_with(|| {
            // Query rights improve display metadata, but aren't required for duplication.
            let opened = Process::open(
                pid,
                PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                mode,
            )
            .or_else(|_| Process::open(pid, PROCESS_DUP_HANDLE, mode));
            // Inaccessible and exited processes are routine during a system scan.
            opened.ok().map(Rc::new)
        })
        .clone()
}

/// Duplicates the current object in the retained process slot without closing the source.
fn duplicate_handle(value: usize, process: &Process) -> windows::core::Result<OwnedHandle> {
    let mut duplicate = HANDLE::default();
    // SAFETY: the retained source process and output pointer are live. A stale
    // snapshot handle value can fail, but never transfers ownership of the source.
    unsafe {
        DuplicateHandle(
            process.raw(),
            HANDLE(value as *mut c_void),
            GetCurrentProcess(),
            &mut duplicate,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    }?;
    // SAFETY: successful DuplicateHandle created a new independent owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate.0) })
}

enum Query {
    /// An earlier worker is still querying the same kernel object.
    Blocked,
    Match,
    Unverified,
    Defer,
    Skip,
}

/// Checks the original slot first. Other slots may alias a pending disk
/// object, including when Windows reused a previously blocked slot.
fn query(
    slot: HandleSlot,
    handle: &OwnedHandle,
    stalled: &[StalledQuery],
    known_file_type: bool,
    probe: bool,
    matcher: &Matcher,
) -> anyhow::Result<Query> {
    if stalled
        .iter()
        .any(|q| q.source == slot && q.matches(handle))
    {
        return Ok(Query::Blocked);
    }
    let raw = HANDLE(handle.as_raw_handle());
    // SAFETY: the worker owns the duplicate throughout this query.
    if unsafe { GetFileType(raw) } != FILE_TYPE_DISK {
        return Ok(Query::Skip);
    }

    // A failed wait (e.g. no SYNCHRONIZE access) cannot rule out an alias.
    // Without a file type index compare before the native object type query.
    let check_aliases = stalled.iter().any(|q| q.source != slot);
    let wait = if probe || (check_aliases && known_file_type) {
        // SAFETY: the borrowed duplicate stays open for this nonblocking wait.
        Some(unsafe { WaitForSingleObject(raw, 0) })
    } else {
        None
    };
    if check_aliases
        && (!known_file_type || matches!(wait, Some(WAIT_TIMEOUT | WAIT_FAILED)))
        && stalled
            .iter()
            .any(|q| q.source != slot && q.matches(handle))
    {
        return Ok(Query::Blocked);
    }
    if !known_file_type && !is_handle_type_file(handle.as_handle())? {
        return Ok(Query::Skip);
    }
    if probe && wait == Some(WAIT_TIMEOUT) {
        return Ok(Query::Defer);
    }
    let path = borrowed_nt_path(handle.as_handle())?;
    if !matcher.matches(path) {
        return Ok(Query::Skip);
    }
    Ok(match matcher.accepts_handle(raw) {
        Ok(true) => Query::Match,
        Ok(false) => Query::Skip,
        Err(_) => Query::Unverified,
    })
}

fn file_object_type(
    mut entries: impl Iterator<Item = SystemHandleTableEntryInfoEx>,
    own_pid: usize,
    target_value: usize,
) -> Option<u16> {
    entries
        .find(|entry| entry.unique_process_id == own_pid && entry.handle_value == target_value)
        .map(|entry| entry.object_type_index)
        .filter(|index| *index != 0)
}

fn is_file_candidate(entry: SystemHandleTableEntryInfoEx, file_type: Option<u16>) -> bool {
    file_type.is_none_or(|index| entry.object_type_index == index)
}

/// Checks whether Windows reports the handle's object type as File.
fn is_handle_type_file(handle: BorrowedHandle<'_>) -> anyhow::Result<bool> {
    let buffer = nt_ext::nt_query_object_loop(handle, ObjectTypeInformation)?;
    let type_name = parse_object_type(&buffer)?;
    Ok(type_name == "File")
}

/// Extracts the type name from an ObjectTypeInformation reply.
fn parse_object_type(buffer: &[u8]) -> anyhow::Result<std::ffi::OsString> {
    ensure!(
        buffer.len() >= size_of::<PUBLIC_OBJECT_TYPE_INFORMATION>(),
        "Buffer too small for PUBLIC_OBJECT_TYPE_INFORMATION"
    );

    // SAFETY: the complete header fits and contains only integers and a raw
    // pointer. The byte slice need not be aligned. extract_utf16 checks the
    // string range without dereferencing the pointer.
    let type_info = unsafe {
        std::ptr::read_unaligned(buffer.as_ptr().cast::<PUBLIC_OBJECT_TYPE_INFORMATION>())
    };
    string_ext::extract_utf16(buffer, type_info.TypeName)
}

/// Returns the native NT path associated with the handle.
pub fn handle_to_nt_path(handle: &Owned<HANDLE>) -> anyhow::Result<PathBuf> {
    // SAFETY: the Windows owner outlives this borrow and retains ownership.
    borrowed_nt_path(unsafe { BorrowedHandle::borrow_raw(handle.0) })
}

/// Reads the object name without transferring ownership from the worker.
fn borrowed_nt_path(handle: BorrowedHandle<'_>) -> anyhow::Result<PathBuf> {
    let object_name_information = OBJECT_INFORMATION_CLASS(1);
    let buffer = nt_ext::nt_query_object_loop(handle, object_name_information)?;
    parse_object_name(&buffer)
}

/// Extracts the native path from an ObjectNameInformation reply.
fn parse_object_name(buffer: &[u8]) -> anyhow::Result<PathBuf> {
    ensure!(
        buffer.len() >= size_of::<OBJECT_NAME_INFORMATION>(),
        "Buffer too small for OBJECT_NAME_INFORMATION"
    );

    // SAFETY: the complete UNICODE_STRING header fits even if unaligned.
    // Its integer fields and raw pointer accept any bit pattern. extract_utf16
    // checks the string range without dereferencing the pointer.
    let name_info =
        unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<OBJECT_NAME_INFORMATION>()) };
    let name = string_ext::extract_utf16(buffer, name_info.Name)?;
    Ok(PathBuf::from(name))
}

/// Validate the complete fixed-size table once, then iterate bounded chunks.
fn handle_entries(
    buffer: &[u8],
) -> anyhow::Result<impl Iterator<Item = SystemHandleTableEntryInfoEx> + Clone + '_> {
    const WORD: usize = std::mem::size_of::<usize>();
    const ENTRY: usize = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let header = buffer
        .get(..2 * WORD)
        .ok_or_else(|| anyhow!("Handle table header is truncated"))?;
    let count = usize::from_ne_bytes(header[..WORD].try_into()?);
    let length = count
        .checked_mul(ENTRY)
        .ok_or_else(|| anyhow!("Handle count overflow"))?;
    let end = (2 * WORD)
        .checked_add(length)
        .ok_or_else(|| anyhow!("Handle table range overflow"))?;
    let records = buffer
        .get(2 * WORD..end)
        .ok_or_else(|| anyhow!("Handle table records are truncated"))?;
    Ok(records.as_chunks::<ENTRY>().0.iter().map(|chunk| {
        // SAFETY: a whole record is present. The C layout contains only integers
        // and opaque pointers (valid for every bit pattern), never dereferenced.
        unsafe { std::ptr::read_unaligned(chunk.as_ptr().cast::<SystemHandleTableEntryInfoEx>()) }
    }))
}
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct SystemHandleTableEntryInfoEx {
    object: *mut ::core::ffi::c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_queries_recognize_a_file_and_return_its_native_path() {
        let path = std::env::current_exe().unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(is_handle_type_file(file.as_handle()).unwrap());
        use std::os::windows::io::IntoRawHandle;
        // SAFETY: transfer the file's sole owned handle to the Windows wrapper.
        let handle = unsafe { Owned::new(HANDLE(file.into_raw_handle())) };
        let nt_path = handle_to_nt_path(&handle).unwrap();
        assert_eq!(nt_path.file_name(), path.file_name());
    }

    #[test]
    fn object_queries_reject_truncated_headers() {
        let short_type = [0; size_of::<PUBLIC_OBJECT_TYPE_INFORMATION>() - 1];
        let short_name = [0; size_of::<OBJECT_NAME_INFORMATION>() - 1];
        assert_eq!(
            parse_object_type(&short_type).unwrap_err().to_string(),
            "Buffer too small for PUBLIC_OBJECT_TYPE_INFORMATION"
        );
        assert_eq!(
            parse_object_name(&short_name).unwrap_err().to_string(),
            "Buffer too small for OBJECT_NAME_INFORMATION"
        );
    }

    #[test]
    fn object_queries_accept_complete_unaligned_headers_with_empty_strings() {
        let bytes = [0u8; size_of::<PUBLIC_OBJECT_TYPE_INFORMATION>() + 1];
        let offset = usize::from(bytes.as_ptr().addr().is_multiple_of(2));
        let buffer = &bytes[offset..];
        assert!(parse_object_type(buffer).unwrap().is_empty());
        assert!(parse_object_name(buffer).unwrap().as_os_str().is_empty());
    }

    /// Builds an initial pass over a controlled snapshot.
    fn batcher(slots: Vec<HandleSlot>) -> HandleBatcher {
        HandleBatcher {
            entries: slots.into_iter(),
            pass: Pass::Initial,
            mode: ScanMode::ReadOnly,
            reclaimed: Pending::new(),
        }
    }

    #[test]
    fn batch_limit_counts_only_successful_duplicates() {
        use std::os::windows::io::AsRawHandle;
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let slot = (std::process::id(), file.as_raw_handle() as usize);
        let mut slots = vec![(u32::MAX, 1), (slot.0, 0)];
        slots.extend(std::iter::repeat_n(slot, BATCH_SIZE + 1));
        let mut batches = batcher(slots);
        let mut cache = ProcessCache::from([(u32::MAX, None)]);
        let scan = HandleScan::default();
        let deferred = HashSet::new();
        for expected in [64, 1] {
            let batch = batches.next_batch(&scan, &deferred, &mut cache).unwrap();
            assert_eq!(batch.len(), expected);
            assert!(batch.iter().all(|(key, handle)| {
                *key == slot && handle.as_raw_handle() != file.as_raw_handle()
            }));
        }
        assert!(batches.next_batch(&scan, &deferred, &mut cache).is_none());
    }

    #[test]
    fn deferred_slots_are_process_specific_and_skip_matched_owners() {
        let mut batches = batcher(vec![]);
        let mut scan = HandleScan::default();
        let pid = std::process::id();
        let deferred = HashSet::from([(pid, 8)]);
        assert!(!batches.should_exclude((pid, 9), &scan, &deferred));

        batches.pass = Pass::Deferred;
        assert!(batches.should_exclude((pid + 1, 8), &scan, &deferred));
        assert!(batches.should_exclude((pid, 9), &scan, &deferred));
        assert!(!batches.should_exclude((pid, 8), &scan, &deferred));
        let owner = cached_process(&mut ProcessCache::new(), pid, ScanMode::ReadOnly).unwrap();
        scan.processes.insert(pid, owner);
        assert!(batches.should_exclude((pid, 8), &scan, &deferred));
    }

    #[test]
    fn merge_keeps_completed_matches_and_accumulates_deferred_work() {
        let mut cache = ProcessCache::new();
        let pid = std::process::id();
        let owner = cached_process(&mut cache, pid, ScanMode::ReadOnly).unwrap();
        let mut scan = HandleScan::default();
        let mut deferred = HashSet::from([(pid, 1)]);
        let batch = Batch {
            results: vec![pid],
            deferred: vec![(pid, 2)],
            unverified: true,
            skipped_blocked_handles: 2,
            ..Default::default()
        };
        let mut outcome = batch.into_outcome(BatchStatus::Failed);
        scan.merge_batch(&mut outcome, &mut deferred, &cache);
        assert_eq!(outcome.status, BatchStatus::Failed);
        scan.merge_batch(
            &mut Batch::default().into_outcome(BatchStatus::Completed),
            &mut deferred,
            &cache,
        );
        assert!(scan.unverified);
        assert_eq!(scan.skipped_blocked_handles, 2);
        assert!(Rc::ptr_eq(&scan.processes[&pid], &owner));
        assert_eq!(deferred, HashSet::from([(pid, 1), (pid, 2)]));
    }

    #[test]
    fn startup_errors_preserve_os_codes_and_partial_results() {
        let denied = || std::io::Error::from_raw_os_error(5);
        let failed = HandleScan::default().start_failed(denied());
        let error = failed.error.unwrap();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(5)
        );
        let busy = HandleScan::default().start_failed(std::io::ErrorKind::WouldBlock.into());
        assert!(busy.interrupted);
        let partial = HandleScan {
            timeouts: 1,
            ..Default::default()
        }
        .start_failed(denied());
        assert!(partial.interrupted);
        assert_eq!(partial.timeouts, 1);
    }

    #[test]
    fn stalled_batch_preserves_results_and_leaves_remaining_work_for_replacement() {
        let executable = std::env::current_exe().unwrap();
        let open = || OwnedHandle::from(std::fs::File::open(&executable).unwrap());
        let (jobs, rx) = mpsc::channel::<Arc<Mutex<Batch>>>();
        let (tx, done) = mpsc::channel();
        let worker = Worker { jobs, done };
        let (resume, wait) = mpsc::channel();
        let old = std::thread::spawn(move || {
            let job = rx.recv().unwrap();
            let in_flight = {
                let mut batch = job.lock().unwrap();
                let (first, _) = batch.pending.pop_front().unwrap();
                batch.results.push(first.0);
                let (second, handle) = batch.pending.pop_front().unwrap();
                batch.deferred.push((4, 1));
                batch.unverified = true;
                let handle = Arc::new(handle);
                batch.current = Some(InFlightQuery {
                    started_at: Instant::now(),
                    query: StalledQuery::new(second, &handle),
                });
                handle
            };
            wait.recv().unwrap();
            drop(in_flight);
            let mut retired = job.lock().unwrap();
            assert!(retired.pending.is_empty());
            assert!(retired.results.is_empty() && retired.current.is_none());
            retired.results.push(2);
            assert!(tx.send(()).is_err());
        });
        let pid = std::process::id();
        let mut session = ScanSession::default();
        let first_blocked = open();
        let alias = first_blocked.try_clone().unwrap();
        let batch = worker.run(
            VecDeque::from([
                ((1, 0), open()),
                ((2, 0), first_blocked),
                ((pid, 1), open()),
                ((3, 0), open()),
            ]),
            false,
            &mut session.stalled_queries,
        );
        drop(worker);
        assert!(session.stalled_queries.snapshot()[0].matches(&alias));
        assert!(ScanSession::default().stalled_queries.snapshot().is_empty());
        assert_eq!(batch.status, BatchStatus::Stalled);
        assert_eq!(batch.results, vec![1]);
        assert_eq!(batch.deferred, [(4, 1)]);
        assert!(batch.unverified);
        // A supplemental match arrived while the worker was being replaced.
        let mut cache = ProcessCache::new();
        let mut scan = HandleScan::default();
        scan.processes.insert(
            pid,
            cached_process(&mut cache, pid, ScanMode::ReadOnly).unwrap(),
        );
        let mut batches = batcher(vec![(pid, 2)]);
        batches.reclaimed = batch.pending;
        let mut pending = batches
            .next_batch(&scan, &HashSet::new(), &mut cache)
            .unwrap();
        assert_eq!(batches.entries.len(), 1);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, (3, 0));
        batches.reclaimed.push_back(((pid, 1), open()));
        assert!(
            batches
                .next_batch(&scan, &HashSet::new(), &mut cache)
                .is_none()
        );
        assert_eq!(batches.entries.len(), 0);
        // Confirmation can see the same blocked object alongside a different open.
        pending.push_front(((2, 0), alias));
        let next = Worker::start(
            &session.workers,
            true,
            Target::open(&executable).unwrap().matcher,
        )
        .unwrap()
        .run(pending, false, &mut session.stalled_queries);
        resume.send(()).unwrap();
        old.join().unwrap();
        assert!(session.stalled_queries.snapshot().is_empty());
        assert_eq!(next.skipped_blocked_handles, 1);
        assert_eq!(batch.results, [1]);
        assert_eq!(next.status, BatchStatus::Completed);
        assert_eq!(next.results, [3]);
    }

    #[test]
    fn matched_pid_is_skipped_inside_the_batch() {
        let path = std::env::current_exe().unwrap();
        let open = || OwnedHandle::from(std::fs::File::open(&path).unwrap());
        let worker = Worker::start(
            &WorkerLimit::default(),
            true,
            Target::open(&path).unwrap().matcher,
        )
        .unwrap();
        let batch = worker.run(
            VecDeque::from([((7, 0), open()), ((7, 0), open()), ((9, 0), open())]),
            false,
            &mut StalledQueries::default(),
        );
        assert_eq!(batch.status, BatchStatus::Completed);
        assert!(batch.pending.is_empty());
        assert_eq!(batch.results, [7, 9]);
    }

    #[test]
    fn termination_needs_positive_evidence_even_when_a_slot_is_reused() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut target = Target::open(file.path()).unwrap();
        target.prepare_for_termination().unwrap();
        let slot = (7, 1);
        let old = Arc::new(OwnedHandle::from(file.reopen().unwrap()));
        let stalled = [StalledQuery::new(slot, &old)];
        let alias = old.try_clone().unwrap();
        let reopened = OwnedHandle::from(file.reopen().unwrap());
        let check = |source, handle, known| {
            query(source, handle, &stalled, known, false, &target.matcher).unwrap()
        };
        assert!(matches!(check(slot, &alias, true), Query::Blocked));
        assert!(matches!(check((8, 2), &alias, false), Query::Blocked));
        assert!(matches!(check(slot, &reopened, true), Query::Match));
        let mut scan = HandleScan::default();
        let mut session = ScanSession::default();
        scan.record_stall(&mut session, &target, |_| panic!("termination lookup"));
        assert!(scan.processes.is_empty());
        assert_eq!(session.timeouts_used, 1);
        drop(old);
        assert!(matches!(check(slot, &alias, true), Query::Match));
    }

    #[test]
    fn first_stall_alone_can_supplement_read_only_results() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let target = Target::open(file.path()).unwrap();
        let pid = std::process::id();
        let holder =
            Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION, ScanMode::ReadOnly).unwrap();
        let mut scan = HandleScan::default();
        let mut session = ScanSession::default();
        scan.record_stall(&mut session, &target, |_| Lookup::Finished(vec![holder]));
        scan.record_stall(&mut session, &target, |_| panic!("second lookup"));
        assert!(scan.processes.contains_key(&pid));
        assert_eq!(scan.timeouts, 2);
        assert_eq!(session.timeouts_used, 2);
        assert!(!scan.interrupted && !scan.lookup_timeout);
    }

    #[test]
    fn lookup_failure_is_final_and_only_a_timeout_costs_an_extra_stall() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let target = Target::open(file.path()).unwrap();
        for result in [Lookup::Finished(vec![]), Lookup::TimedOut] {
            let mut scan = HandleScan::default();
            let mut session = ScanSession::default();
            let timed_out = matches!(result, Lookup::TimedOut);
            scan.record_stall(&mut session, &target, |_| result);
            scan.record_stall(&mut session, &target, |_| panic!("retried lookup"));
            assert_eq!(scan.lookup_timeout, timed_out);
            assert_eq!(session.timeouts_used, 2 + usize::from(timed_out));
            assert!(!scan.interrupted);
        }
    }

    #[test]
    fn neither_handle_nor_lookup_timeouts_can_overrun_the_shared_budget() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let target = Target::open(file.path()).unwrap();
        for remaining in [1, 2] {
            let mut scan = HandleScan::default();
            let mut session = ScanSession {
                timeouts_used: SCAN_LIMIT - remaining,
                ..Default::default()
            };
            scan.record_stall(&mut session, &target, |_| {
                assert_eq!(remaining, 2, "lookup after budget exhaustion");
                Lookup::TimedOut
            });
            assert_eq!(scan.lookup_timeout, remaining == 2);
            assert_eq!(session.timeouts_used, SCAN_LIMIT);
            assert!(scan.interrupted);
        }
    }

    #[test]
    fn ambiguous_hard_links_disable_supplemental_lookup() {
        let directory = tempfile::tempdir().unwrap();
        let file = tempfile::NamedTempFile::new_in(&directory).unwrap();
        std::fs::hard_link(file.path(), directory.path().join("alias")).unwrap();
        let target = Target::open(file.path()).unwrap();
        assert!(!target.single_link);
        let mut scan = HandleScan::default();
        scan.record_stall(&mut ScanSession::default(), &target, |_| {
            panic!("ambiguous lookup")
        });
        assert!(scan.processes.is_empty());
    }

    #[test]
    fn exhausted_budget_is_not_reset_by_confirmation() {
        let mut target = Target::open(std::env::current_exe().unwrap()).unwrap();
        target.prepare_for_termination().unwrap();
        let mut session = ScanSession::default();
        for _ in 0..SCAN_LIMIT {
            session.charge();
        }
        let scan = enum_handles(&target, &mut session);
        assert!(scan.interrupted && scan.processes.is_empty());
        assert_eq!(scan.timeouts, 0);
    }

    #[test]
    fn dispatch_failure_returns_unstarted_handles() {
        let (jobs, rx) = mpsc::channel();
        let (_tx, done) = mpsc::channel();
        drop(rx);
        let outcome =
            Worker { jobs, done }.run(one_pending_handle(), false, &mut StalledQueries::default());
        assert_eq!(outcome.status, BatchStatus::Failed);
        assert_eq!(outcome.pending.len(), 1);
    }

    /// Supplies one owned handle for dispatch and recovery tests.
    fn one_pending_handle() -> Pending {
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        Pending::from([((7, 1), file.into())])
    }

    #[test]
    fn disconnected_worker_preserves_completed_work_without_charging_a_stall() {
        let (jobs, rx) = mpsc::channel::<Arc<Mutex<Batch>>>();
        let (tx, done) = mpsc::channel();
        let worker = Worker { jobs, done };
        let thread = std::thread::spawn(move || {
            let job = rx.recv().unwrap();
            let mut batch = job.lock().unwrap();
            let (slot, _handle) = batch.pending.pop_front().unwrap();
            batch.results.push(slot.0);
            drop(batch);
            drop(tx);
        });
        let outcome = worker.run(one_pending_handle(), false, &mut StalledQueries::default());
        thread.join().unwrap();
        assert_eq!(outcome.status, BatchStatus::Failed);
        assert_eq!(outcome.results, [7]);
        assert!(outcome.pending.is_empty());
    }

    #[test]
    fn timeout_before_any_handle_starts_fails_without_a_second_wait() {
        let job = Mutex::new(Batch {
            pending: one_pending_handle(),
            ..Default::default()
        });
        let mut events = [Err(mpsc::RecvTimeoutError::Timeout)].into_iter();
        let outcome = Worker::wait_for_batch(&job, &mut StalledQueries::default(), |_| {
            events.next().unwrap()
        });
        assert_eq!(outcome.status, BatchStatus::Failed);
        assert_eq!(outcome.pending.len(), 1);
        assert!(job.lock().unwrap().pending.is_empty());
    }

    #[test]
    fn finished_batch_waits_once_more_for_the_notice_without_holding_the_lock() {
        use mpsc::RecvTimeoutError::{Disconnected, Timeout};
        for (notice, expected) in [
            (Ok(()), BatchStatus::Completed),
            (Err(Timeout), BatchStatus::Failed),
            (Err(Disconnected), BatchStatus::Failed),
        ] {
            let job = Mutex::new(Batch {
                results: vec![7],
                ..Default::default()
            });
            let mut events = [Err(Timeout), notice].into_iter();
            let outcome = Worker::wait_for_batch(&job, &mut StalledQueries::default(), |wait| {
                assert_eq!(wait, TIMEOUT);
                if events.len() == 1 {
                    assert!(job.try_lock().unwrap().results.is_empty());
                }
                events.next().unwrap()
            });
            assert_eq!(events.len(), 0);
            assert_eq!(outcome.status, expected);
            assert_eq!(outcome.results, [7]);
        }
    }

    #[test]
    fn new_in_flight_handle_gets_its_remaining_time() {
        let job = Mutex::new(Batch::default());
        let mut events = [Err(mpsc::RecvTimeoutError::Timeout), Ok(())].into_iter();
        let outcome = Worker::wait_for_batch(&job, &mut StalledQueries::default(), |wait| {
            let mut batch = job.try_lock().unwrap();
            if events.len() == 2 {
                let file = Arc::new(OwnedHandle::from(tempfile::tempfile().unwrap()));
                batch.current = Some(InFlightQuery {
                    started_at: Instant::now() - TIMEOUT / 4,
                    query: StalledQuery::new((7, 0), &file),
                });
            } else {
                assert!(!wait.is_zero() && wait <= TIMEOUT * 3 / 4);
                batch.current = None;
                batch.results.push(7);
            }
            events.next().unwrap()
        });
        assert_eq!(outcome.status, BatchStatus::Completed);
        assert_eq!(outcome.results, [7]);
    }

    #[test]
    fn file_type_filter_uses_live_sample_and_has_a_fallback() {
        let file = SystemHandleTableEntryInfoEx {
            unique_process_id: 17,
            handle_value: 42,
            object_type_index: 73,
            ..Default::default()
        };
        let other = SystemHandleTableEntryInfoEx {
            object_type_index: 8,
            ..Default::default()
        };
        let index = file_object_type([other, file].into_iter(), 17, 42);
        assert_eq!(index, Some(73));
        assert!(is_file_candidate(file, index));
        assert!(!is_file_candidate(other, index));
        assert_eq!(file_object_type([other].into_iter(), 17, 42), None);
        assert!(is_file_candidate(other, None));
    }

    fn handle_entry(pid: usize, handle: usize, type_index: u16) -> SystemHandleTableEntryInfoEx {
        SystemHandleTableEntryInfoEx {
            unique_process_id: pid,
            handle_value: handle,
            object_type_index: type_index,
            ..Default::default()
        }
    }

    #[test]
    fn candidates_use_the_scanners_target_before_excluding_its_handles() {
        let entries = [
            handle_entry(2000, 50, 73),
            handle_entry(3000, 42, 8), // Same handle value in another process.
            handle_entry(1000, 43, 8),
            handle_entry(1000, 42, 73), // Target sample.
            handle_entry(1000, 44, 73),
            handle_entry(4000, 70, 73),
        ];
        let snapshot = collect_file_candidates(entries.into_iter(), 1000, 42).unwrap();
        assert!(snapshot.known_file_type);
        assert_eq!(snapshot.slots, [(2000, 50), (4000, 70)]);
    }

    #[test]
    fn missing_or_zero_sample_keeps_all_external_candidates() {
        for sample in [handle_entry(1000, 43, 73), handle_entry(1000, 42, 0)] {
            let entries = [
                sample,
                handle_entry(2000, 50, 73),
                handle_entry(3000, 42, 8),
            ];
            let snapshot = collect_file_candidates(entries.into_iter(), 1000, 42).unwrap();
            assert!(!snapshot.known_file_type);
            assert_eq!(snapshot.slots, [(2000, 50), (3000, 42)]);
        }
    }

    #[test]
    fn live_file_snapshot_excludes_all_scanner_handles() {
        let held = tempfile::NamedTempFile::new().unwrap();
        let target = Target::open(held.path()).unwrap();
        let snapshot = file_snapshot(target.handle().0 as usize).unwrap();
        assert!(
            snapshot
                .slots
                .iter()
                .all(|&(pid, _)| pid != std::process::id())
        );
    }

    #[test]
    fn process_cache_reuses_identity_and_caches_open_failures() {
        let mut cache = HashMap::new();
        let first = cached_process(&mut cache, std::process::id(), ScanMode::ReadOnly).unwrap();
        for _ in 0..100 {
            let again = cached_process(&mut cache, std::process::id(), ScanMode::ReadOnly).unwrap();
            assert!(Rc::ptr_eq(&first, &again));
            assert!(cached_process(&mut cache, u32::MAX, ScanMode::ReadOnly).is_none());
        }
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn handle_table_validates_count_before_iterating() {
        let word = std::mem::size_of::<usize>();
        let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
        let pid_offset = std::mem::offset_of!(SystemHandleTableEntryInfoEx, unique_process_id);
        for expected in [vec![], vec![17usize], vec![17usize, 42, 99]] {
            let mut buffer = vec![0; 2 * word + expected.len() * entry_size];
            buffer[..word].copy_from_slice(&expected.len().to_ne_bytes());
            for (index, pid) in expected.iter().enumerate() {
                let offset = 2 * word + index * entry_size + pid_offset;
                buffer[offset..offset + word].copy_from_slice(&pid.to_ne_bytes());
            }
            assert_eq!(
                handle_entries(&buffer)
                    .unwrap()
                    .map(|entry| entry.unique_process_id)
                    .collect::<Vec<_>>(),
                expected
            );
            if !expected.is_empty() {
                assert!(handle_entries(&buffer[..buffer.len() - 1]).is_err());
            }
        }
        assert!(handle_entries(&[]).is_err());
        let mut overflow = vec![0; 2 * word];
        overflow[..word].copy_from_slice(&usize::MAX.to_ne_bytes());
        assert!(handle_entries(&overflow).is_err());
    }
}
