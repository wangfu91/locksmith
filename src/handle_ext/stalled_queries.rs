//! Weak references to one command's timed-out worker duplicates.
//! Snapshots never keep a blocked file open after the worker returns.

use super::HandleSlot;
use std::{
    os::windows::io::{AsRawHandle, OwnedHandle},
    sync::{Arc, Weak},
};
use windows::Win32::Foundation::{CompareObjectHandles, HANDLE};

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

/// Only the scanner updates this list. Each worker receives a weak snapshot.
#[derive(Default)]
pub(super) struct StalledQueries(Vec<StalledQuery>);

impl StalledQueries {
    /// Remember a timeout without keeping the worker's file open.
    pub(super) fn register(&mut self, query: StalledQuery) {
        if query.handle.strong_count() > 0 {
            self.0.push(query);
        }
    }

    /// Drop expired entries before dispatch. A worker can still finish later.
    pub(super) fn snapshot(&mut self) -> Vec<StalledQuery> {
        self.0.retain(|q| q.handle.strong_count() > 0);
        self.0.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_detects_aliases_but_does_not_pin_completed_queries() {
        let mut registry = StalledQueries::default();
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
