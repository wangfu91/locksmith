//! Best-effort, read-only Windows file and directory usage scans.
//!
//! Pass a file or directory to [`scan`]. The default `cli` feature also builds
//! the command-line tool. Set `default-features = false` for library-only use.
//!
//! ```no_run
//! let report = win_locksmith::scan(r"C:\work\report.txt")?;
//! for process in &report.processes {
//!     println!("{} {:?}", process.pid, process.name());
//! }
//! if report.has_warnings() {
//!     eprintln!("Some processes may be missing");
//! }
//! # Ok::<(), win_locksmith::ScanError>(())
//! ```
use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Mutex,
};
mod file_holders;
mod handle_ext;
mod nt_ext;
mod path_ext;
mod process_ext;
mod string_ext;
mod workers;

#[cfg(feature = "cli")]
mod cli;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub use cli::main as cli_main;

/// Failures that prevent the library from returning a scan report.
/// A failure of only one discovery stage produces an incomplete report.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScanError {
    /// The supplied path was empty or contained a NUL character.
    #[error("the path must be nonempty and contain no NUL characters")]
    InvalidPath,

    /// Windows could not open the target or resolve its native disk path.
    #[error("cannot inspect {}: {source}", path.display())]
    Target {
        /// The path supplied to [`scan`].
        path: PathBuf,
        /// Inspect [`io::Error::kind`] for missing files or access restrictions.
        #[source]
        source: io::Error,
    },

    /// Both discovery stages failed. Each error is available separately.
    #[error("handle scan failed: {handles}; module scan failed: {modules}")]
    ScanFailed {
        /// The system handle enumeration error.
        handles: io::Error,
        /// The process module enumeration error.
        modules: io::Error,
    },
}

// Recover Win32 errors even through internal anyhow context. Validation
// failures without a Windows error code keep their original diagnostic.
fn io_error(error: anyhow::Error) -> io::Error {
    if let Some(native) = error.downcast_ref::<windows::core::Error>() {
        return native.clone().into();
    }
    error
        .downcast::<io::Error>()
        .unwrap_or_else(io::Error::other)
}

/// A process observed during a scan. Equality compares the reported fields,
/// which cannot establish process identity across scans.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessInfo {
    /// Windows may reuse this process ID after the process exits.
    pub pid: u32,
    /// May be unavailable if the process has exited or access was denied.
    pub image_path: Option<PathBuf>,
}

impl ProcessInfo {
    /// Borrow the executable file name, including its extension, if available.
    /// This preserves native Windows strings and performs no additional I/O.
    pub fn name(&self) -> Option<&OsStr> {
        self.image_path.as_deref()?.file_name()
    }
}

/// Owned results that may be sent to another thread without keeping OS handles open.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ScanReport {
    /// Sorted by PID. Matching a file does not imply preventing its deletion.
    pub processes: Vec<ProcessInfo>,
    /// A scan stage stopped early, failed or had to skip caller handles.
    pub incomplete: bool,
    /// Individual stalled queries, including supplemental PID lookup.
    pub timeouts: usize,
    /// Handle checks skipped because a previous query for the same object
    /// was still pending. Multiple aliases may count separately. These skips
    /// do not consume the timeout budget or by themselves set `incomplete`.
    pub skipped_blocked_handles: usize,
    /// Host handles were skipped in a pass because scanner-owned handles
    /// could not be isolated. Loaded modules are checked independently.
    pub host_handles_skipped: bool,
}

impl ScanReport {
    /// Whether a stage was incomplete or a check timed out or was skipped. A clean report
    /// can still miss protected processes or files opened after the snapshot.
    pub fn has_warnings(&self) -> bool {
        self.incomplete || self.timeouts > 0 || self.skipped_blocked_handles > 0
    }
}

/// Scan a file or a directory tree. Concurrent calls queue within this library instance.
/// Run this blocking operation off the UI thread. The per-query timeout is not
/// a deadline for the whole scan. Protected processes may be inaccessible.
///
/// A timed-out worker can retain a duplicate until Windows returns. Later
/// scans may skip the same object and count the skipped checks in
/// [`ScanReport::skipped_blocked_handles`]. When all
/// worker slots are busy, the report is incomplete. Check
/// [`ScanReport::has_warnings`] before interpreting an empty result.
///
/// # Errors
///
/// Returns [`ScanError::InvalidPath`] for empty paths or embedded NULs and
/// [`ScanError::Target`] if opening or resolving the target fails. If both
/// handle and module enumeration fail, returns [`ScanError::ScanFailed`].
/// A single stage failure preserves the other stage's results.
pub fn scan(path: impl AsRef<Path>) -> Result<ScanReport, ScanError> {
    static LOCK: Mutex<()> = Mutex::new(());
    let path = path.as_ref();
    if path.as_os_str().is_empty() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(ScanError::InvalidPath);
    }
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target = path_ext::Target::open(path).map_err(|error| ScanError::Target {
        path: path.to_owned(),
        source: io_error(error),
    })?;
    let mut budget = handle_ext::Budget::default();
    discover(&target, &mut budget).into_report()
}

struct Discovery {
    matches: HashMap<u32, Rc<process_ext::Process>>,
    timeouts: usize,
    skipped_blocked_handles: usize,
    unverified: bool,
    interrupted: bool,
    host_handles_skipped: bool,
    handle_error: Option<anyhow::Error>,
    module_error: Option<anyhow::Error>,
}

/// Combines handle and module matches. Module scanning skips existing matches
/// and the host process when the scan policy excludes it.
fn discover(target: &path_ext::Target, budget: &mut handle_ext::Budget) -> Discovery {
    let handles = handle_ext::enum_handles(target, budget);
    let mut excluded_pids: HashSet<_> = handles.processes.keys().copied().collect();
    if !target.scan_mode().includes_host() {
        excluded_pids.insert(std::process::id());
    }
    let modules = process_ext::scan_process_modules(target, &excluded_pids);
    Discovery::merge(handles, modules)
}

impl Discovery {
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

    fn incomplete(&self) -> bool {
        self.handle_error.is_some()
            || self.module_error.is_some()
            || self.host_handles_skipped
            || self.interrupted
            || self.unverified
    }

    fn into_report(self) -> Result<ScanReport, ScanError> {
        let incomplete = self.incomplete();
        if let (Some(handles), Some(modules)) = (self.handle_error, self.module_error) {
            return Err(ScanError::ScanFailed {
                handles: io_error(handles),
                modules: io_error(modules),
            });
        }
        let mut processes: Vec<_> = self
            .matches
            .into_values()
            .map(|process| ProcessInfo {
                pid: process.pid,
                image_path: process.image_path().ok(),
            })
            .collect();
        processes.sort_unstable_by_key(|p| p.pid);
        Ok(ScanReport {
            processes,
            timeouts: self.timeouts,
            skipped_blocked_handles: self.skipped_blocked_handles,
            incomplete,
            host_handles_skipped: self.host_handles_skipped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use handle_ext::HandleScan;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

    #[test]
    fn name_preserves_native_units_and_handles_missing_metadata() {
        let mut process = ProcessInfo {
            pid: 123,
            image_path: None,
        };
        assert_eq!(process.name(), None);
        let name = std::ffi::OsString::from_wide(&[0xd800, 46, 101, 120, 101]);
        process.image_path = Some(Path::new(r"C:\apps").join(&name));
        assert_eq!(process.name(), Some(name.as_os_str()));
        assert_eq!(process.clone(), process);
    }

    #[test]
    fn two_failed_stages_preserve_both_causes() {
        let denied = windows::core::Error::from_hresult(windows::Win32::Foundation::E_ACCESSDENIED);
        let handles = anyhow::Error::new(denied).context("enumerating handles");
        let modules = io::Error::from_raw_os_error(87);
        let error = Discovery::merge(
            HandleScan {
                error: Some(handles),
                ..Default::default()
            },
            Err(modules.into()),
        )
        .into_report()
        .unwrap_err();
        let ScanError::ScanFailed { handles, modules } = error else {
            panic!("expected both scan failures");
        };
        assert_eq!(handles.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(handles.raw_os_error(), Some(5));
        assert_eq!(modules.raw_os_error(), Some(87));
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
            let report = discovery.into_report().unwrap();
            assert!(report.incomplete && report.has_warnings());
            assert_eq!(report.timeouts, 0);
            assert_eq!(report.processes.len(), 1);
            assert_eq!(report.processes[0].pid, pid);
        }
    }

    #[test]
    fn repeated_blocked_checks_warn_without_charging_timeouts() {
        let scan = handle_ext::HandleScan {
            skipped_blocked_handles: 3,
            ..Default::default()
        };
        let report = Discovery::merge(scan, Ok(vec![])).into_report().unwrap();
        assert_eq!(report.skipped_blocked_handles, 3);
        assert_eq!(report.timeouts, 0);
        assert!(report.has_warnings());
        assert!(!report.incomplete);
    }

    #[test]
    fn warnings_distinguish_timeouts_and_incomplete_coverage() {
        for (timeouts, lookup_timeout, interrupted, skipped) in [
            (0, false, false, false),
            (1, false, false, false),
            (1, true, false, false),
            (0, false, true, false),
            (0, false, false, true),
        ] {
            let handles = HandleScan {
                timeouts,
                lookup_timeout,
                interrupted,
                host_handles_skipped: skipped,
                ..Default::default()
            };
            let discovery = Discovery::merge(handles, Ok(vec![]));
            assert_eq!(discovery.incomplete(), interrupted || skipped);
            let report = discovery.into_report().unwrap();
            assert_eq!(report.incomplete, interrupted || skipped);
            assert_eq!(report.host_handles_skipped, skipped);
            assert_eq!(report.timeouts, timeouts + usize::from(lookup_timeout));
            assert_eq!(
                report.has_warnings(),
                interrupted || skipped || timeouts > 0
            );
        }
    }
}
