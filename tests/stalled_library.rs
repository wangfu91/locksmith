//! Real synchronous I/O in a dedicated test process so other tests do not
//! inherit the pending watch or affect the scan sequence.
use std::{
    fs::{File, OpenOptions},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    thread,
    time::{Duration, Instant},
};
use win_locksmith::scan;
use windows::Win32::{
    Foundation::{HANDLE, WAIT_TIMEOUT},
    Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_NOTIFY_CHANGE_FILE_NAME, ReadDirectoryChangesW,
    },
    System::Threading::WaitForSingleObject,
};

#[test]
fn aliases_of_one_watch_do_not_exhaust_the_library() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let target = tempfile::NamedTempFile::new()?;
    let watch = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(directory.path())?;
    // More aliases than the live worker limit, all sharing one file object.
    let aliases = (0..17)
        .map(|_| watch.try_clone())
        .collect::<Result<Vec<_>, _>>()?;
    let reader = thread::spawn(move || {
        let mut buffer = [0u32; 1024];
        let mut written = 0;
        // SAFETY: synchronous I/O keeps the directory, aligned buffer and
        // byte count live until the wake file is created.
        unsafe {
            ReadDirectoryChangesW(
                HANDLE(watch.as_raw_handle()),
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                false,
                FILE_NOTIFY_CHANGE_FILE_NAME,
                Some(&mut written),
                None,
                None,
            )
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    // SAFETY: the alias remains open for the zero-time wait.
    while unsafe { WaitForSingleObject(HANDLE(aliases[0].as_raw_handle()), 0) } != WAIT_TIMEOUT {
        assert!(
            Instant::now() < deadline && !reader.is_finished(),
            "watch failed to start"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // Keep the target closed so a match cannot bypass this process's watches.
    let path = target.into_temp_path();
    let first = scan(&path)?;
    assert!(first.timeouts >= 1 && !first.incomplete, "{first:?}");
    for _ in 0..17 {
        let report = scan(&path)?;
        assert!(!report.incomplete && report.has_warnings(), "{report:?}");
        assert!(
            report.skipped_blocked_handles >= aliases.len(),
            "{report:?}"
        );
    }
    let held = File::open(&path)?;
    let report = scan(&path)?;
    assert!(report.processes.iter().any(|p| p.pid == std::process::id()));
    assert!(!report.incomplete);
    drop(held);
    File::create_new(directory.path().join("wake"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !reader.is_finished() {
        assert!(Instant::now() < deadline, "watch failed to finish");
        thread::sleep(Duration::from_millis(10));
    }
    reader.join().unwrap()?;
    // The same objects are still open. Once the old query returns, they
    // must be eligible for normal matching again, including in the host.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let report = scan(directory.path())?;
        if report.processes.iter().any(|p| p.pid == std::process::id()) {
            assert!(!report.incomplete);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "watch stayed excluded: {report:?}"
        );
    }
    drop(aliases);
    Ok(())
}
