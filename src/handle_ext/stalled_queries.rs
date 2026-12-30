//! A weak registry of timed-out worker duplicates shared across scans.
//! Snapshots never keep a blocked file open after the worker returns.

use super::HandleSlot;
use std::{
    os::windows::io::{AsRawHandle, OwnedHandle},
    sync::{Arc, Mutex, Weak},
};
use windows::Win32::Foundation::{CompareObjectHandles, HANDLE};

pub(super) static STALLED: StalledQueries = StalledQueries(Mutex::new(Vec::new()));

/// A source slot is a search hint only. Windows can reuse either number.
#[derive(Clone)]
pub(super) struct StalledQuery {
    pub(super) source: HandleSlot,
    handle: Weak<OwnedHandle>,
}

impl StalledQuery {
    /// Tracks a worker's duplicate without extending its lifetime.
    pub(super) fn new(source: HandleSlot, handle: &Arc<OwnedHandle>) -> Self {
        Self {
            source,
            handle: Arc::downgrade(handle),
        }
    }

    /// Pin the old duplicate only while comparing kernel object identities.
    pub(super) fn matches(&self, candidate: &OwnedHandle) -> bool {
        let Some(old) = self.handle.upgrade() else {
            return false;
        };
        // SAFETY: the upgraded owner and candidate borrow keep both handles live.
        unsafe {
            CompareObjectHandles(
                HANDLE(old.as_raw_handle()),
                HANDLE(candidate.as_raw_handle()),
            )
            .as_bool()
        }
    }
}

/// Synchronized only at timeout and batch boundaries, never around native calls.
#[derive(Default)]
pub(super) struct StalledQueries(Mutex<Vec<StalledQuery>>);

impl StalledQueries {
    /// Record only the query the scanner actually stopped waiting for.
    pub(super) fn register(&self, query: StalledQuery) {
        let mut entries = self.0.lock().unwrap();
        entries.retain(|q| q.handle.strong_count() > 0);
        if query.handle.strong_count() > 0 {
            entries.push(query);
        }
    }

    /// Prune completed queries. A worker can still finish after this snapshot.
    pub(super) fn snapshot(&self) -> Vec<StalledQuery> {
        let mut entries = self.0.lock().unwrap();
        entries.retain(|q| q.handle.strong_count() > 0);
        entries.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_detects_aliases_but_does_not_pin_completed_queries() {
        let registry = StalledQueries::default();
        let file = tempfile::NamedTempFile::new().unwrap();
        let owner = Arc::new(OwnedHandle::from(file.reopen().unwrap()));
        let alias = owner.try_clone().unwrap();
        let independent = OwnedHandle::from(file.reopen().unwrap());
        registry.register(StalledQuery::new((1, 2), &owner));
        let snapshot = registry.snapshot();
        assert!(snapshot[0].matches(&alias));
        assert!(!snapshot[0].matches(&independent));
        drop(owner);
        assert!(!snapshot[0].matches(&alias));
        assert!(registry.snapshot().is_empty());
    }
}
