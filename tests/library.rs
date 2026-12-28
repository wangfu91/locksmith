use std::{fs::File, process, thread};
use win_locksmith::{ProcessInfo, ScanError, ScanReport, scan};

#[test]
fn rejects_invalid_targets() {
    assert!(matches!(scan(""), Err(ScanError::InvalidPath)));
    let file = std::env::current_exe().unwrap();
    let mut invalid = file.into_os_string();
    invalid.push("\0ignored");
    assert!(matches!(scan(invalid), Err(ScanError::InvalidPath)));
}

#[test]
fn missing_target_preserves_path_and_windows_error() {
    let path = std::env::temp_dir().join(format!(
        "locksmith-missing-{}-{}.tmp",
        process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    for (path, code) in [(path.clone(), 2), (path.join("child.txt"), 3)] {
        let error = scan(&path).unwrap_err();
        assert!(std::error::Error::source(&error).is_some());
        match error {
            ScanError::Target {
                path: reported,
                source,
            } => {
                assert_eq!(reported, path);
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
                assert_eq!(source.raw_os_error(), Some(code));
            }
            other => panic!("unexpected error: {other}"),
        }
    }
}

#[test]
fn public_results_are_owned_and_thread_safe() {
    fn data<T: Clone + Send + Sync + 'static>() {}
    fn error<T: std::error::Error + Send + Sync + 'static>() {}
    data::<ProcessInfo>();
    data::<ScanReport>();
    error::<ScanError>();
}

#[test]
fn simultaneous_scans_distinguish_the_callers_file_from_internal_handles() {
    let path = std::env::temp_dir().join(format!("locksmith-host-{}.tmp", process::id()));
    let file = File::create_new(&path).unwrap();
    let check = |held: bool| {
        thread::scope(|s| {
            let jobs: Vec<_> = (0..3).map(|_| s.spawn(|| scan(&path).unwrap())).collect();
            for job in jobs {
                let report: ScanReport = job.join().unwrap();
                assert!(!report.incomplete, "{report:?}");
                let owner = report.processes.iter().find(|p| p.pid == process::id());
                assert_eq!(owner.is_some(), held, "{report:?}");
                if let Some(owner) = owner {
                    assert_eq!(owner.name(), std::env::current_exe().unwrap().file_name());
                }
                assert_eq!(report.has_warnings(), report.timeouts > 0);
                assert!(
                    report
                        .processes
                        .windows(2)
                        .all(|pair| pair[0].pid < pair[1].pid)
                );
            }
        });
    };
    check(true);
    drop(file);
    check(false);
    std::fs::remove_file(path).unwrap();
}
