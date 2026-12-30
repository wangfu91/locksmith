//! Bounds the number of worker jobs that can outlive the scanner's wait.
//! Scan and lookup threads share one limit. Only the count is shared, so
//! reserving a permit does not need to publish any other memory.

use crate::handle_ext::SCAN_LIMIT;
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
    thread::Builder,
    time::{Duration, Instant},
};

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// Holds one worker slot until the thread finishes or fails to start.
struct Permit;

impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Fail immediately if all workers are still busy.
fn reserve() -> io::Result<Permit> {
    ACTIVE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            (count < SCAN_LIMIT).then_some(count + 1)
        })
        .map(|_| Permit)
        .map_err(|_| io::ErrorKind::WouldBlock.into())
}

/// Reserve before spawning so a caller timeout cannot release a live worker.
pub(crate) fn spawn(job: impl FnOnce() + Send + 'static) -> io::Result<()> {
    let permit = reserve()?;
    Builder::new().spawn(move || {
        let _permit = permit;
        job();
    })?;
    Ok(())
}

/// Give a retiring worker a bounded chance to release its permit.
pub(crate) fn wait_for_free_slot() {
    let deadline = Instant::now() + Duration::from_millis(5);
    while ACTIVE.load(Ordering::Relaxed) == SCAN_LIMIT && Instant::now() < deadline {
        std::thread::yield_now();
    }
}

/// Keep tests of admission independent of other tests' retiring workers.
#[cfg(test)]
pub(crate) fn isolate_workers() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let deadline = Instant::now() + Duration::from_secs(5);
    while ACTIVE.load(Ordering::Relaxed) != 0 {
        assert!(
            Instant::now() < deadline,
            "previous test left a worker running"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    guard
}

/// Hold slots without native I/O while a test owns the worker isolation lock.
#[cfg(test)]
pub(crate) fn hold_scan_slots(count: usize) -> impl Drop {
    (0..count).map(|_| reserve().unwrap()).collect::<Vec<_>>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_retired_worker_keeps_its_slot_until_it_finishes() {
        let _guard = isolate_workers();
        let _other = hold_scan_slots(SCAN_LIMIT - 1);
        let (resume, wait) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let permit = reserve().unwrap();
            let worker = scope.spawn(move || {
                let _permit = permit;
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
            });
            let blocked = reserve();
            resume.send(()).unwrap();
            worker.join().unwrap();
            assert!(matches!(blocked, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
            let _replacement = reserve().unwrap();
        });
    }
}
