//! Each live native worker owns one slot until its thread returns, even if
//! the caller stops waiting. Only the worker writes its current duplicate.
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
};

const FREE: usize = 0;
const IDLE: usize = usize::MAX;
const LOOKUP: usize = usize::MAX - 1;
static SLOTS: [AtomicUsize; crate::handle_ext::SCAN_LIMIT] =
    [const { AtomicUsize::new(FREE) }; crate::handle_ext::SCAN_LIMIT];

pub(crate) struct Permit<'a>(&'a AtomicUsize);

impl Permit<'_> {
    pub fn current(&self, handle: Option<&std::os::windows::io::OwnedHandle>) {
        use std::os::windows::io::AsRawHandle;
        self.0.store(
            handle.map_or(IDLE, |h| h.as_raw_handle() as usize),
            Ordering::Release,
        );
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.store(FREE, Ordering::Release);
    }
}

/// A lookup can reopen the path while running, so its internal handles cannot
/// be enumerated reliably. In that case skip host handles and report the gap.
pub(crate) fn previous_duplicates() -> Option<Vec<usize>> {
    let mut handles = Vec::new();
    for slot in &SLOTS {
        match slot.load(Ordering::Acquire) {
            FREE | IDLE => (),
            LOOKUP => return None,
            handle => handles.push(handle),
        }
    }
    Some(handles)
}

fn reserve(slots: &[AtomicUsize], initial: usize) -> io::Result<Permit<'_>> {
    slots
        .iter()
        .find_map(|slot| {
            slot.compare_exchange(FREE, initial, Ordering::AcqRel, Ordering::Relaxed)
                .ok()
                .map(|_| Permit(slot))
        })
        .ok_or_else(|| io::ErrorKind::WouldBlock.into())
}

pub(crate) fn spawn(job: impl FnOnce(&Permit<'_>) + Send + 'static) -> io::Result<()> {
    let permit = reserve(&SLOTS, IDLE)?;
    std::thread::Builder::new().spawn(move || job(&permit))?;
    Ok(())
}

pub(crate) fn spawn_lookup(job: impl FnOnce() + Send + 'static) -> io::Result<()> {
    // Reserve before spawning. A timed-out caller may return before the thread starts.
    let permit = reserve(&SLOTS, LOOKUP)?;
    std::thread::Builder::new().spawn(move || {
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
    while previous_duplicates().is_none() {
        assert!(
            Instant::now() < deadline,
            "previous test left a lookup running"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_retired_worker_keeps_its_slot_until_it_finishes() {
        let slots = [AtomicUsize::new(FREE)];
        let (resume, wait) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let permit = reserve(&slots, IDLE).unwrap();
            let worker = scope.spawn(move || {
                let _permit = permit;
                wait.recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            });
            let blocked = reserve(&slots, LOOKUP);
            resume.send(()).unwrap();
            worker.join().unwrap();
            assert!(matches!(blocked, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
            let lookup = reserve(&slots, LOOKUP).unwrap();
            assert_eq!(slots[0].load(Ordering::Acquire), LOOKUP);
            drop(lookup);
            assert_eq!(slots[0].load(Ordering::Acquire), FREE);
        });
    }
}
