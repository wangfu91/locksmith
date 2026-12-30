//! Limits the number of live workers across scans and tracks their temporary handles.
//!
//! A Windows call can keep a worker blocked after the scan stops waiting.
//! The worker keeps its slot until it exits. Only that worker updates the slot
//! to record which duplicate handle it is checking.
//!
//! Later scans use these records to avoid mistaking Locksmith's temporary
//! handles for files opened by the host application.
use std::{
    io,
    os::windows::io::{AsRawHandle, OwnedHandle},
    sync::atomic::{AtomicUsize, Ordering},
    thread::Builder,
};

/// The activity recorded in one worker slot.
#[derive(Debug, PartialEq, Eq)]
enum SlotState {
    /// Available for a new worker.
    Free,
    /// Reserved by a scan worker with no current handle.
    Idle,
    /// Reserved by a lookup whose temporary handles cannot be fully enumerated.
    Lookup,
    /// A scan worker is checking this duplicate handle.
    Checking(usize),
}

/// The task that determines a worker's initial slot state.
enum WorkerKind {
    /// Checks duplicated handles one at a time.
    Scan,
    /// Supplements the scan by asking Windows which processes use the target file.
    Lookup,
}

/// One atomic integer holds either a marker for Free, Idle, or Lookup
/// or the raw handle the worker is checking.
struct Slot(AtomicUsize);

impl Slot {
    const FREE: usize = 0;
    const IDLE: usize = usize::MAX;
    const LOOKUP: usize = usize::MAX - 1;

    /// Creates a free slot.
    const fn new() -> Self {
        Self(AtomicUsize::new(Self::FREE))
    }

    /// Atomically claims the slot for this worker kind only if it is free.
    fn try_reserve(&self, kind: &WorkerKind) -> bool {
        let initial = match kind {
            WorkerKind::Scan => Self::IDLE,
            WorkerKind::Lookup => Self::LOOKUP,
        };
        self.0
            .compare_exchange(Self::FREE, initial, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    /// Reads the atomic value and decodes it into the current worker state.
    fn load(&self) -> SlotState {
        match self.0.load(Ordering::Acquire) {
            Self::FREE => SlotState::Free,
            Self::IDLE => SlotState::Idle,
            Self::LOOKUP => SlotState::Lookup,
            handle => SlotState::Checking(handle),
        }
    }

    /// Encodes and publishes the state supplied by the slot owner.
    fn store(&self, state: SlotState) {
        let value = match state {
            SlotState::Free => Self::FREE,
            SlotState::Idle => Self::IDLE,
            SlotState::Lookup => Self::LOOKUP,
            SlotState::Checking(handle) => handle,
        };
        self.0.store(value, Ordering::Release);
    }
}

static SLOTS: [Slot; crate::handle_ext::SCAN_LIMIT] =
    [const { Slot::new() }; crate::handle_ext::SCAN_LIMIT];

/// Holds a worker slot until dropped.
pub(crate) struct Permit<'a>(&'a Slot);

impl Permit<'_> {
    /// Registers the worker's current handle. `None` clears the registration without releasing the slot.
    pub fn set_current(&self, handle: Option<&OwnedHandle>) {
        self.0.store(handle.map_or(SlotState::Idle, |h| {
            SlotState::Checking(h.as_raw_handle() as usize)
        }));
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.store(SlotState::Free);
    }
}

/// Lists worker handles to skip so Locksmith does not falsely report that
/// the host application is using a file.
///
/// `Some(vec![])` means nothing to skip. `None` means a lookup may open
/// additional handles, so the list could be incomplete.
pub(crate) fn worker_handles_to_exclude() -> Option<Vec<usize>> {
    handles_to_exclude(&SLOTS)
}

/// Collects handles from `Checking` slots in the given slice, returning
/// `None` if any slot is in the `Lookup` state.
fn handles_to_exclude(slots: &[Slot]) -> Option<Vec<usize>> {
    let mut handles = Vec::new();
    for slot in slots {
        match slot.load() {
            SlotState::Free | SlotState::Idle => (),
            SlotState::Lookup => return None,
            SlotState::Checking(handle) => handles.push(handle),
        }
    }
    Some(handles)
}

/// Claims a slot until the permit drops, returning `WouldBlock` instead of
/// waiting if no slot is available.
fn reserve(slots: &[Slot], kind: WorkerKind) -> io::Result<Permit<'_>> {
    slots
        .iter()
        .find(|slot| slot.try_reserve(&kind))
        .map(Permit)
        .ok_or_else(|| io::ErrorKind::WouldBlock.into())
}

/// Starts a scan worker that uses its permit to track each duplicate it checks.
pub(crate) fn spawn(job: impl FnOnce(&Permit<'_>) + Send + 'static) -> io::Result<()> {
    let permit = reserve(&SLOTS, WorkerKind::Scan)?;
    Builder::new().spawn(move || job(&permit))?;
    Ok(())
}

/// Give the retiring scan worker a bounded opportunity to return its slot.
/// Availability is only a hint. The lookup must still reserve a slot atomically.
pub(crate) fn wait_for_free_slot() {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(5);
    while !SLOTS.iter().any(|slot| slot.load() == SlotState::Free)
        && std::time::Instant::now() < deadline
    {
        std::thread::yield_now();
    }
}

/// Starts a target PID lookup that keeps its slot until it finishes,
/// even if the caller times out.
pub(crate) fn spawn_lookup(job: impl FnOnce() + Send + 'static) -> io::Result<()> {
    // Reserve before spawning. A timed-out caller may return before the thread starts.
    let permit = reserve(&SLOTS, WorkerKind::Lookup)?;
    Builder::new().spawn(move || {
        // Keep the lookup slot until job returns, even if the caller has timed out.
        let _permit = permit;
        job();
    })?;
    Ok(())
}

// Direct worker tests bypass scan()'s lock. Changing the global slots during
// another test's snapshot would correctly suppress its host-process matches.
#[cfg(test)]
pub(crate) fn isolate_workers() -> std::sync::MutexGuard<'static, ()> {
    use std::time::{Duration, Instant};
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // A timed-out lookup can finish after its test releases the lock.
    let deadline = Instant::now() + Duration::from_secs(5);
    while worker_handles_to_exclude().is_none() {
        assert!(
            Instant::now() < deadline,
            "previous test left a lookup running"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    guard
}

/// Hold slots without native I/O while a test owns the worker isolation lock.
#[cfg(test)]
pub(crate) fn hold_scan_slots(count: usize) -> Vec<Permit<'static>> {
    (0..count)
        .map(|_| reserve(&SLOTS, WorkerKind::Scan).unwrap())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_a_handle_keeps_the_slot_reserved() {
        let slots = [Slot::new(), Slot::new()];
        let handle =
            OwnedHandle::from(std::fs::File::open(std::env::current_exe().unwrap()).unwrap());
        let scan = reserve(&slots, WorkerKind::Scan).unwrap();
        assert_eq!(handles_to_exclude(&slots), Some(vec![]));
        scan.set_current(Some(&handle));
        assert_eq!(
            handles_to_exclude(&slots),
            Some(vec![handle.as_raw_handle() as usize])
        );
        let lookup = reserve(&slots, WorkerKind::Lookup).unwrap();
        assert_eq!(handles_to_exclude(&slots), None);
        scan.set_current(None);
        assert_eq!(slots[0].load(), SlotState::Idle);
        assert!(reserve(&slots, WorkerKind::Scan).is_err());
        drop(lookup);
        assert_eq!(handles_to_exclude(&slots), Some(vec![]));
    }

    #[test]
    fn a_retired_worker_keeps_its_slot_until_it_finishes() {
        let slots = [Slot::new()];
        let (resume, wait) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let permit = reserve(&slots, WorkerKind::Scan).unwrap();
            let worker = scope.spawn(move || {
                let _permit = permit;
                wait.recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            });
            let blocked = reserve(&slots, WorkerKind::Lookup);
            resume.send(()).unwrap();
            worker.join().unwrap();
            assert!(matches!(blocked, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
            let lookup = reserve(&slots, WorkerKind::Lookup).unwrap();
            assert_eq!(slots[0].load(), SlotState::Lookup);
            drop(lookup);
            assert_eq!(slots[0].load(), SlotState::Free);
        });
    }
}
