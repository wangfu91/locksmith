use anyhow::Context;
use clap::{CommandFactory, Parser};
use colored::Colorize;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Instant;
use windows::Win32::System::Console::GetConsoleProcessList;

mod handle_ext;
mod nt_ext;
mod path_ext;
mod process_ext;
mod string_ext;
mod target_pids;
mod wide_query;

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

fn main() -> ExitCode {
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
    let scan = find_locker(cli, &mut budget, "scan")?;
    scan.print_results(start.elapsed());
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
    let fresh = find_locker(cli, budget, "confirmation")?;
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

fn kill_processes(
    processes: &HashMap<u32, ProcessResult>,
    fresh: &HashMap<u32, ProcessResult>,
    target: &path_ext::Target,
) -> KillReport {
    terminate_all(processes.keys().copied(), |pid| {
        let original = &processes[&pid].process;
        let current = fresh.get(&pid).context("Target use no longer confirmed")?;
        anyhow::ensure!(
            pid > 4 && pid != std::process::id() && original.same_identity(&current.process),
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
    unverified: bool,
    processes: HashMap<u32, ProcessResult>,
    partial: bool,
}

impl ScanResult {
    fn should_warn_timeout(&self) -> bool {
        self.timed_out && self.processes.is_empty() && !self.partial
    }

    fn print_results(&self, elapsed: std::time::Duration) {
        if self.processes.is_empty() {
            if !self.partial && !self.timed_out {
                eprintln!("No locker found");
            }
            return;
        }
        println!(
            "Found {} locker(s) in {:.2}s:\n",
            self.processes.len(),
            elapsed.as_secs_f64()
        );
        let mut results: Vec<_> = self.processes.values().collect();
        results.sort_by_key(|result| result.pid);
        for result in results {
            println!(
                "pid: {}\nname: {}\npath: {}\n",
                result.pid,
                result.name.to_string_lossy(),
                result.path.display()
            );
        }
    }
}

fn find_locker(
    cli: &Cli,
    budget: &mut handle_ext::Budget,
    stage: &str,
) -> anyhow::Result<ScanResult> {
    let reference_path = &cli.path;

    if reference_path.as_os_str().is_empty() {
        return Err(anyhow::anyhow!("Path cannot be empty"));
    }

    if !reference_path.exists() {
        return Err(anyhow::anyhow!(
            "Path does not exist: {}",
            reference_path.display()
        ));
    }

    let mut target = path_ext::Target::open(reference_path)
        .with_context(|| "Failed to convert Win32 path to NT path")?;

    if cli.kill {
        target.prepare_kill()?;
    }
    let mut matches = HashMap::<u32, Rc<process_ext::Process>>::new();
    let mut partial;
    let mut timed_out = false;
    let mut unverified = false;
    match handle_ext::enum_handles(cli.kill, &target, budget) {
        Ok(scan) => {
            unverified = scan.unverified;
            if unverified {
                eprintln!(
                    "Warning: {stage}: Could not verify a matching file handle. Results may be incomplete. No processes terminated."
                );
            }
            partial = scan.interrupted || unverified;
            timed_out = scan.timeouts > 0 || scan.lookup_timeout;
            if scan.interrupted {
                if budget.exhausted() {
                    eprintln!(
                        "Warning: {stage}: Scan stopped at the timeout limit ({} timeouts in this scan). Results may be incomplete.",
                        scan.timeouts + usize::from(scan.lookup_timeout)
                    );
                } else {
                    eprintln!(
                        "Warning: {stage}: Handle scan stopped unexpectedly. Results may be incomplete."
                    );
                }
            }
            matches = scan.processes;
        }
        Err(_) => {
            eprintln!("Warning: {stage}: Could not scan open handles; results may be incomplete.");
            partial = true;
        }
    }
    let mut already_matched: std::collections::HashSet<_> = matches.keys().copied().collect();
    if cli.kill {
        already_matched.insert(std::process::id());
    }
    match process_ext::scan_process_modules(&target, &already_matched, cli.kill) {
        Ok(processes) => {
            for process in processes {
                matches.entry(process.pid).or_insert(process);
            }
        }
        Err(_) => {
            eprintln!(
                "Warning: {stage}: Could not scan process modules; results may be incomplete."
            );
            partial = true;
        }
    }
    let result = ScanResult {
        target,
        timed_out,
        unverified,
        processes: describe_matches(matches, |process| process.image_path()),
        partial,
    };
    if result.should_warn_timeout() {
        eprintln!(
            "Warning: {stage}: Some checks timed out. A process may still be using this path."
        );
    }
    Ok(result)
}

fn describe_matches(
    matches: HashMap<u32, Rc<process_ext::Process>>,
    mut describe: impl FnMut(&process_ext::Process) -> anyhow::Result<PathBuf>,
) -> HashMap<u32, ProcessResult> {
    matches
        .into_iter()
        .map(|(pid, process)| {
            let path = describe(&process).unwrap_or_else(|_| PathBuf::from("unknown"));
            let name = path.file_name().unwrap_or_default().to_owned();
            (
                pid,
                ProcessResult {
                    pid,
                    process,
                    name,
                    path,
                },
            )
        })
        .collect()
}
#[derive(Debug)]
struct ProcessResult {
    process: Rc<process_ext::Process>,
    pid: u32,
    name: OsString,
    path: PathBuf,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_metadata_failure_preserves_confirmed_match() {
        let process = Rc::new(
            process_ext::Process::open(
                std::process::id(),
                windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                false,
            )
            .unwrap(),
        );
        let mut matches = HashMap::new();
        matches.entry(process.pid).or_insert(Rc::clone(&process));
        matches.entry(process.pid).or_insert(Rc::clone(&process));
        let mut calls = 0;
        let results = describe_matches(matches, |_| {
            calls += 1;
            anyhow::bail!("process exited");
        });
        assert_eq!(calls, 1);
        assert_eq!(results.len(), 1);
        assert_eq!(results[&process.pid].path, PathBuf::from("unknown"));
        assert!(Rc::ptr_eq(&process, &results[&process.pid].process));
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
fn individual_timeouts_only_warn_for_empty_completed_scans() {
    let path = std::env::current_exe().unwrap();
    let mut scan = ScanResult {
        target: path_ext::Target::open(path).unwrap(),
        timed_out: false,
        partial: false,
        unverified: false,
        processes: HashMap::new(),
    };
    assert!(!scan.should_warn_timeout());
    scan.timed_out = true;
    assert!(scan.should_warn_timeout());
    scan.partial = true;
    assert!(!scan.should_warn_timeout());

    scan.partial = false;
    let pid = std::process::id();
    let process = process_ext::Process::open(
        pid,
        windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
        false,
    )
    .unwrap();
    scan.processes = describe_matches(HashMap::from([(pid, Rc::new(process))]), |p| p.image_path());
    assert!(!scan.should_warn_timeout());
}
