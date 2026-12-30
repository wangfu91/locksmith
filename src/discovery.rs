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
    fn merge(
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

#[cfg(test)]
mod tests {
    use super::*;
    use handle_ext::HandleScan;
    use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

    #[test]
    fn failed_stages_preserve_both_errors() {
        let scan = Discovery::merge(
            HandleScan {
                error: Some(anyhow::anyhow!("handles")),
                ..Default::default()
            },
            Err(anyhow::anyhow!("modules")),
        );
        assert!(scan.incomplete());
        assert_eq!(scan.handle_error.unwrap().to_string(), "handles");
        assert_eq!(scan.module_error.unwrap().to_string(), "modules");
    }

    #[test]
    fn either_stage_can_supply_a_partial_result() {
        let pid = std::process::id();
        let owner = Rc::new(
            process_ext::Process::open(
                pid,
                PROCESS_QUERY_LIMITED_INFORMATION,
                path_ext::ScanMode::ReadOnly,
            )
            .unwrap(),
        );
        let mut handles = HandleScan::default();
        handles.processes.insert(pid, Rc::clone(&owner));
        for discovery in [
            Discovery::merge(handles, Err(anyhow::anyhow!("modules unavailable"))),
            Discovery::merge(
                HandleScan {
                    error: Some(anyhow::anyhow!("handles unavailable")),
                    ..Default::default()
                },
                Ok(vec![owner]),
            ),
        ] {
            assert!(discovery.incomplete());
            assert_eq!(discovery.matches.len(), 1);
            assert_eq!(discovery.matches[&pid].pid, pid);
        }
    }

    #[test]
    fn timeouts_and_skips_are_independent_of_interruption() {
        for interrupted in [false, true] {
            for lookup_timeout in [false, true] {
                let handles = HandleScan {
                    timeouts: 1,
                    lookup_timeout,
                    interrupted,
                    skipped_blocked_handles: 3,
                    ..Default::default()
                };
                let scan = Discovery::merge(handles, Ok(vec![]));
                assert_eq!(scan.incomplete(), interrupted);
                assert_eq!(scan.timeouts, 1 + usize::from(lookup_timeout));
                assert_eq!(scan.skipped_blocked_handles, 3);
            }
        }
    }
}
