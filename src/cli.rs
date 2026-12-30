use anyhow::Context;
use clap::{CommandFactory, Parser};
use colored::Colorize;
use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Instant;
use windows::Win32::System::Console::GetConsoleProcessList;

use crate::{handle_ext, path_ext, process_ext};

#[derive(Parser, Debug)]
#[command(name = "locksmith", version)]
#[command(author = "Fu Wang <wangfu91@hotmail.com>")]
#[command(
    about = "locksmith - Find processes locking your files",
    long_about = "A Windows utility to find out which processes are using your files",
    after_help = r#"Examples:
  locksmith "C:\path\to\file.txt"
  locksmith "C:\path\to\folder"
  locksmith --kill "C:\path\to\file.txt""#
)]
struct Cli {
    /// File or directory to check for processes using it
    #[arg(required = true)]
    path: PathBuf,

    /// Forcefully kill the processes locking the file (requires confirmation)
    #[arg(short = 'k', long, default_value_t = false)]
    kill: bool,
}

/// Entry point for the packaged executable. Parses the host command line
/// and may exit the process. Applications should call [`crate::scan`].
pub fn main() -> ExitCode {
    match run_cli() {
        Ok(status) => status,
        Err(error) => {
            eprintln!("Error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli() -> anyhow::Result<ExitCode> {
    if std::env::args_os().len() == 1 && has_standalone_console() {
        Cli::command().print_long_help()?;
        println!("\n\nPress Enter to close this window.");
        io::stdout().flush()?;
        io::stdin().read_line(&mut String::new())?;
        return Ok(ExitCode::SUCCESS);
    }
    run(&Cli::parse())
}

fn has_standalone_console() -> bool {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return false;
    }
    let mut processes = [0; 2];
    // SAFETY: Windows writes process IDs into a live, bounded output slice.
    // A console containing only this process was opened for standalone launch.
    unsafe { GetConsoleProcessList(&mut processes) == 1 }
}

fn run(cli: &Cli) -> anyhow::Result<ExitCode> {
    let start = Instant::now();
    let mut budget = handle_ext::Budget::default();
    let scan = scan_target(cli, &mut budget, "scan")?;
    scan.print_results(start);
    if !cli.kill || scan.processes.is_empty() {
        return Ok(scan_status(scan.partial));
    }
    confirm_and_terminate(cli, &scan, &mut budget)
}

/// Recheck the target and its users after confirmation. Only processes from
/// the original list that still match on the second scan may be terminated.
fn confirm_and_terminate(
    cli: &Cli,
    scan: &ScanResult,
    budget: &mut handle_ext::Budget,
) -> anyhow::Result<ExitCode> {
    if scan.unverified {
        return Ok(scan_status(true));
    }
    if budget.exhausted() {
        eprintln!("Scan budget exhausted. Cannot revalidate. No processes terminated.");
        return Ok(scan_status(true));
    }
    println!(
        "{}",
        "WARNING: Forcefully terminating these processes can cause data loss."
            .bold()
            .yellow()
    );
    if !confirm_termination(&mut io::stdin().lock(), &mut io::stdout().lock())? {
        println!("Operation cancelled by user.");
        return Ok(scan_status(scan.partial));
    }

    // Re-scan after user interaction. Never terminate a newly discovered PID.
    let fresh = scan_target(cli, budget, "confirmation")?;
    scan.target.verify_identity(&fresh.target)?;
    if fresh.partial {
        eprintln!("Confirmation scan incomplete. No processes terminated.");
        return Ok(scan_status(true));
    }

    let report = kill_processes(&scan.processes, &fresh.processes, &scan.target);
    for (pid, error) in &report.failures {
        eprintln!("Failed to terminate PID {pid}: {error}");
    }
    println!(
        "Termination requested successfully for {} process(es).",
        report.succeeded
    );
    anyhow::ensure!(
        report.failures.is_empty(),
        "Failed to terminate {} process(es)",
        report.failures.len()
    );
    Ok(scan_status(scan.partial))
}

fn scan_status(partial: bool) -> ExitCode {
    if partial {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn confirm_termination(
    input: &mut impl io::BufRead,
    output: &mut impl Write,
) -> anyhow::Result<bool> {
    write!(output, "Proceed with termination? (y/N): ")?;
    output
        .flush()
        .context("Failed to flush the confirmation prompt")?;
    let mut answer = String::new();
    input
        .read_line(&mut answer)
        .context("Failed to read confirmation")?;
    Ok(answer.trim().eq_ignore_ascii_case("y"))
}

#[derive(Default)]
struct KillReport {
    succeeded: usize,
    failures: Vec<(u32, String)>,
}

/// Process handles retained by PID for display and identity checks across scans.
type ProcessMatches = HashMap<u32, Rc<process_ext::Process>>;

/// Rechecks each original process and the target before using the original handle.
fn kill_processes(
    processes: &ProcessMatches,
    fresh: &ProcessMatches,
    target: &path_ext::Target,
) -> KillReport {
    terminate_all(processes.keys().copied(), |pid| {
        let original = &processes[&pid];
        let current = fresh.get(&pid).context("Target use no longer confirmed")?;
        anyhow::ensure!(
            pid > 4 && pid != std::process::id() && original.same_identity(current),
            "Process identity could not be confirmed"
        );
        // Keep both the original object and the last path check alive.
        let _guard = target.verify_path()?;
        original.terminate()
    })
}

fn terminate_all(
    processes: impl IntoIterator<Item = u32>,
    mut terminate: impl FnMut(u32) -> anyhow::Result<()>,
) -> KillReport {
    let mut report = KillReport::default();
    for pid in processes {
        match terminate(pid) {
            Ok(()) => report.succeeded += 1,
            Err(error) => report.failures.push((pid, format!("{error:#}"))),
        }
    }
    report
}
/// Combined handle and module matches. A partial scan can still provide useful
/// results for display, but cannot confirm a termination request.
struct ScanResult {
    target: path_ext::Target,
    timed_out: bool,
    skipped_blocked: bool,
    unverified: bool,
    processes: ProcessMatches,
    partial: bool,
}

impl ScanResult {
    /// Warn once for an empty result unless a stage already explained the gap.
    fn check_warning(&self) -> Option<&'static str> {
        if self.partial || !self.processes.is_empty() {
            return None;
        }
        match (self.timed_out, self.skipped_blocked) {
            (true, true) => Some(
                "Some checks timed out or were skipped because earlier queries are still blocked.",
            ),
            (false, true) => {
                Some("Some checks were skipped because earlier queries are still blocked.")
            }
            (true, false) => Some("Some checks timed out."),
            (false, false) => None,
        }
    }

    /// Resolves each path once and stops the scan timer before sorting by PID.
    fn display_rows(&self, start: Instant) -> (Vec<(u32, PathBuf)>, std::time::Duration) {
        let mut rows: Vec<_> = self
            .processes
            .iter()
            .map(|(&pid, process)| {
                let path = process
                    .image_path()
                    .unwrap_or_else(|_| PathBuf::from("unknown"));
                (pid, path)
            })
            .collect();
        let elapsed = start.elapsed();
        rows.sort_unstable_by_key(|(pid, _)| *pid);
        (rows, elapsed)
    }

    /// Prints the initial scan without changing the handles retained for confirmation.
    fn print_results(&self, start: Instant) {
        if self.processes.is_empty() {
            if !self.partial && self.check_warning().is_none() {
                eprintln!("No locker found");
            }
            return;
        }
        let (rows, elapsed) = self.display_rows(start);
        println!(
            "Found {} locker(s) in {:.2}s:\n",
            rows.len(),
            elapsed.as_secs_f64()
        );
        for (pid, path) in rows {
            let name = path.file_name().unwrap_or_default();
            println!(
                "pid: {pid}\nname: {}\npath: {}\n",
                name.to_string_lossy(),
                path.display()
            );
        }
    }
}

/// Scans the requested target and retains matches for display or termination
/// revalidation without querying display metadata.
fn scan_target(
    cli: &Cli,
    budget: &mut handle_ext::Budget,
    stage: &str,
) -> anyhow::Result<ScanResult> {
    let reference_path = &cli.path;

    if reference_path.as_os_str().is_empty() {
        return Err(anyhow::anyhow!("Path cannot be empty"));
    }

    let mut target = path_ext::Target::open(reference_path)?;

    if cli.kill {
        target.prepare_for_termination()?;
    }
    let discovery = crate::discover(&target, budget);
    let partial = discovery.incomplete();
    let crate::Discovery {
        matches,
        timeouts,
        skipped_blocked_handles,
        unverified,
        interrupted,
        host_handles_skipped,
        handle_error,
        module_error,
    } = discovery;
    if unverified {
        eprintln!(
            "Warning: {stage}: Could not verify a matching file handle. Results may be incomplete. No processes terminated."
        );
    }
    if handle_error.is_some() {
        eprintln!("Warning: {stage}: Could not scan open handles; results may be incomplete.");
    } else if interrupted {
        if budget.exhausted() {
            eprintln!(
                "Warning: {stage}: Scan stopped at the timeout limit ({timeouts} timeouts in this scan). Results may be incomplete."
            );
        } else {
            eprintln!(
                "Warning: {stage}: Handle scan stopped unexpectedly. Results may be incomplete."
            );
        }
    }
    if host_handles_skipped {
        eprintln!(
            "Warning: {stage}: Host process handles were skipped. Results may be incomplete."
        );
    }
    if module_error.is_some() {
        eprintln!("Warning: {stage}: Could not scan process modules; results may be incomplete.");
    }
    let timed_out = timeouts > 0;
    let result = ScanResult {
        target,
        timed_out,
        skipped_blocked: skipped_blocked_handles > 0,
        unverified,
        processes: matches,
        partial,
    };
    if let Some(reason) = result.check_warning() {
        eprintln!("Warning: {stage}: {reason} A process may still be using this path.");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_lookup_only_marks_the_cli_partial_when_host_handles_are_needed() {
        let _guard = crate::workers::isolate_workers();
        let (resume, wait) = std::sync::mpsc::channel::<()>();
        crate::workers::spawn_lookup(move || {
            let _ = wait.recv();
        })
        .unwrap();
        let cli = Cli {
            path: std::env::current_exe().unwrap(),
            kill: false,
        };
        let result = scan_target(&cli, &mut handle_ext::Budget::default(), "scan").unwrap();
        assert!(result.processes.contains_key(&std::process::id()));
        assert_eq!(scan_status(result.partial), ExitCode::from(2));
        assert!(result.check_warning().is_none());

        let kill = Cli { kill: true, ..cli };
        let confirmation =
            scan_target(&kill, &mut handle_ext::Budget::default(), "confirmation").unwrap();
        drop(resume);
        assert!(!confirmation.processes.contains_key(&std::process::id()));
        assert_eq!(scan_status(confirmation.partial), ExitCode::SUCCESS);
    }

    #[test]
    fn display_sorts_by_pid_and_keeps_matches_without_query_rights() {
        use windows::Win32::System::Threading::{
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };
        let path = std::env::current_exe().unwrap();
        let pid = std::process::id();
        let open = |rights| {
            Rc::new(process_ext::Process::open(pid, rights, path_ext::ScanMode::ReadOnly).unwrap())
        };
        let limited = open(PROCESS_SYNCHRONIZE);
        let readable = open(PROCESS_QUERY_LIMITED_INFORMATION);
        let expected = readable.image_path().unwrap();
        let scan = ScanResult {
            target: path_ext::Target::open(&path).unwrap(),
            processes: HashMap::from([(42, Rc::clone(&limited)), (7, readable)]),
            timed_out: false,
            skipped_blocked: false,
            unverified: false,
            partial: false,
        };
        process_ext::IMAGE_PATH_CALLS.set(0);
        let (rows, _) = scan.display_rows(Instant::now());
        assert_eq!(process_ext::IMAGE_PATH_CALLS.get(), 2);
        assert!(Rc::ptr_eq(&scan.processes[&42], &limited));
        assert_eq!(rows, [(7, expected), (42, PathBuf::from("unknown"))]);
    }

    #[test]
    fn confirmation_keeps_matching_processes_without_querying_image_paths() {
        use std::process::{Command, Stdio};
        let _guard = crate::workers::isolate_workers();
        let path = std::env::current_exe().unwrap();
        // The child inherits an open handle to this executable and waits for input.
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(std::fs::File::open(&path).unwrap())
            .spawn()
            .unwrap();
        let cli = Cli { path, kill: true };
        let mut budget = handle_ext::Budget::default();
        process_ext::IMAGE_PATH_CALLS.set(0);
        let initial = scan_target(&cli, &mut budget, "scan").unwrap();
        assert_eq!(process_ext::IMAGE_PATH_CALLS.get(), 0);
        initial.print_results(Instant::now());
        let count = process_ext::IMAGE_PATH_CALLS.get();
        assert_eq!(count, initial.processes.len());
        let fresh = scan_target(&cli, &mut budget, "confirmation").unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(initial.processes[&pid].same_identity(&fresh.processes[&pid]));
        assert_eq!(process_ext::IMAGE_PATH_CALLS.get(), count);
    }

    #[test]
    fn termination_summary_keeps_all_failures_and_successes() {
        let mut visited = Vec::new();
        let report = terminate_all([17, 42, 99], |pid| {
            visited.push(pid);
            if pid == 42 {
                anyhow::bail!("access denied");
            }
            Ok(())
        });
        assert_eq!(visited, [17, 42, 99]);
        assert_eq!(report.succeeded, 2);
        assert_eq!(report.failures, [(42, "access denied".into())]);
    }

    #[test]
    fn confirmation_defaults_to_no_and_requires_explicit_yes() {
        for (answer, expected) in [("", false), ("n\n", false), ("yes\n", false), ("Y\n", true)] {
            assert_eq!(
                confirm_termination(&mut io::Cursor::new(answer), &mut Vec::new()).unwrap(),
                expected
            );
        }
        assert_eq!(scan_status(false), std::process::ExitCode::SUCCESS);
        assert_eq!(scan_status(true), std::process::ExitCode::from(2));
    }

    #[test]
    fn confirmation_io_failures_are_propagated() {
        let invalid_utf8 = [0xff, b'\n'];
        assert!(confirm_termination(&mut io::Cursor::new(invalid_utf8), &mut Vec::new()).is_err());
        struct BrokenOutput;
        impl Write for BrokenOutput {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed output"))
            }
        }
        assert!(confirm_termination(&mut io::Cursor::new("y\n"), &mut BrokenOutput).is_err());
    }
}

#[test]
fn individual_gaps_only_warn_for_empty_completed_scans() {
    let path = std::env::current_exe().unwrap();
    let mut scan = ScanResult {
        target: path_ext::Target::open(path).unwrap(),
        timed_out: false,
        skipped_blocked: false,
        partial: false,
        unverified: false,
        processes: HashMap::new(),
    };
    assert!(scan.check_warning().is_none());
    scan.skipped_blocked = true;
    assert!(scan.check_warning().unwrap().contains("skipped"));
    assert_eq!(scan_status(scan.partial), ExitCode::SUCCESS);
    scan.skipped_blocked = false;
    scan.timed_out = true;
    assert_eq!(scan.check_warning(), Some("Some checks timed out."));
    scan.skipped_blocked = true;
    assert!(
        scan.check_warning()
            .unwrap()
            .contains("timed out or were skipped")
    );
    scan.partial = true;
    assert!(scan.check_warning().is_none());

    scan.partial = false;
    let pid = std::process::id();
    let process = process_ext::Process::open(
        pid,
        windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
        path_ext::ScanMode::ReadOnly,
    )
    .unwrap();
    scan.processes.insert(pid, Rc::new(process));
    assert!(scan.check_warning().is_none());
}
