//! Limit the number of live scan and lookup jobs in a single CLI invocation.
//! A stalled worker can outlive the scan that started it.

use crate::handle_ext::SCAN_LIMIT;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{Builder, JoinHandle},
};

/// Counts live jobs independently of the timeout budget. A worker can still
/// be finishing when the next scan starts, even after a successful batch.
#[derive(Default)]
pub(crate) struct WorkerLimit {
    active: Arc<AtomicUsize>,
}

/// A job holds its slot until it returns, even after a caller timeout.
struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl WorkerLimit {
    /// Fail immediately if all workers are busy. Only the count is shared,
    /// so this operation does not need to publish other memory.
    fn reserve(&self) -> io::Result<Permit> {
        self.active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < SCAN_LIMIT).then_some(count + 1)
            })
            .map(|_| Permit(Arc::clone(&self.active)))
            .map_err(|_| io::ErrorKind::WouldBlock.into())
    }

    /// Reserve before spawning. On a startup error the closure drops its permit.
    pub(crate) fn spawn(&self, job: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
        let permit = self.reserve()?;
        Builder::new().spawn(move || {
            let _permit = permit;
            job();
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn worker_limit_is_local_and_releases_capacity_only_on_exit() {
        let workers = WorkerLimit::default();
        let _other: Vec<_> = (1..SCAN_LIMIT)
            .map(|_| workers.reserve().unwrap())
            .collect();
        let (resume, wait) = std::sync::mpsc::channel();
        let worker = workers
            .spawn(move || {
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
            })
            .unwrap();
        let blocked = workers.spawn(|| panic!("started beyond the worker limit"));
        assert!(WorkerLimit::default().reserve().is_ok());
        resume.send(()).unwrap();
        worker.join().unwrap();
        assert!(matches!(blocked, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        let _replacement = workers.reserve().unwrap();
    }
}
