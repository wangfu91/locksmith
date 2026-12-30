//! Combines handle and module evidence while retaining process identities.
use crate::{handle_ext, path_ext, process_ext};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

/// Process matches and coverage from both discovery stages.
pub(crate) struct Discovery {
    pub(crate) matches: HashMap<u32, Rc<process_ext::Process>>,
    pub(crate) timeouts: usize,
    pub(crate) skipped_blocked_handles: usize,
    pub(crate) unverified: bool,
    pub(crate) interrupted: bool,
    pub(crate) host_handles_skipped: bool,
    pub(crate) handle_error: Option<anyhow::Error>,
    pub(crate) module_error: Option<anyhow::Error>,
}

/// Combines handle and module matches. Module scanning skips existing matches
/// and the host process when the scan policy excludes it.
pub(crate) fn discover(target: &path_ext::Target, budget: &mut handle_ext::Budget) -> Discovery {
    let handles = handle_ext::enum_handles(target, budget);
    let mut excluded_pids: HashSet<_> = handles.processes.keys().copied().collect();
    if !target.scan_mode().includes_host() {
        excluded_pids.insert(std::process::id());
    }
    let modules = process_ext::scan_process_modules(target, &excluded_pids);
    Discovery::merge(handles, modules)
}

impl Discovery {
    /// Keep matches from the successful stage even when the other fails.
    pub(crate) fn merge(
        scan: handle_ext::HandleScan,
        modules: anyhow::Result<Vec<Rc<process_ext::Process>>>,
    ) -> Self {
        let mut matches = scan.processes;
        let module_error = match modules {
            Ok(processes) => {
                for process in processes {
                    matches.entry(process.pid).or_insert(process);
                }
                None
            }
            Err(error) => Some(error),
        };
        Self {
            matches,
            skipped_blocked_handles: scan.skipped_blocked_handles,
            timeouts: scan.timeouts + usize::from(scan.lookup_timeout),
            unverified: scan.unverified,
            interrupted: scan.interrupted,
            host_handles_skipped: scan.host_handles_skipped,
            handle_error: scan.error,
            module_error,
        }
    }

    /// Individual stalled checks can leave gaps without stopping enumeration.
    pub(crate) fn incomplete(&self) -> bool {
        self.handle_error.is_some()
            || self.module_error.is_some()
            || self.host_handles_skipped
            || self.interrupted
            || self.unverified
    }
}
