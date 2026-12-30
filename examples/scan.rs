//! List processes using a Windows file or directory.
use std::{env, ffi::OsStr, process::ExitCode};
use win_locksmith::{ScanError, scan};

fn main() -> ExitCode {
    let Some(path) = env::args_os().nth(1) else {
        eprintln!("Usage: scan <path>");
        return ExitCode::from(2);
    };
    let report = match scan(path) {
        Ok(report) => report,
        Err(ScanError::Target { path, source }) => {
            eprintln!("Cannot inspect {}: {source}", path.display());
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("Scan failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    for process in &report.processes {
        let name = process.name().unwrap_or(OsStr::new("<unknown>"));
        println!("{}  {}", process.pid, name.to_string_lossy());
        if let Some(path) = &process.image_path {
            println!("    {}", path.display());
        }
    }

    if report.has_warnings() {
        eprintln!(
            "Some processes may be missing. Timed-out queries: {}. Skipped blocked checks: {}.",
            report.timeouts, report.skipped_blocked_handles
        );
        if report.host_handles_skipped {
            eprintln!("Some application handles were skipped.");
        }
        return ExitCode::from(2);
    }
    if report.processes.is_empty() {
        println!("No matching processes found.");
    }
    ExitCode::SUCCESS
}
