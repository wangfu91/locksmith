use std::process::Command;

fn reports_pid(stdout: &str, pid: u32) -> bool {
    let row = format!("pid: {pid}");
    stdout.lines().any(|line| line == row)
}

fn assert_found_this_process(result: &std::process::Output) {
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    let output = String::from_utf8_lossy(&result.stdout);
    assert!(reports_pid(&output, std::process::id()), "{output}");
}

#[test]
fn scans_long_native_file_names_and_their_parent_directory() -> anyhow::Result<()> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    let dir = tempfile::tempdir()?;
    let mut directory = dir.path().canonicalize()?;
    for index in 0..8 {
        directory.push(format!("目录{index}-{}", "路径".repeat(35)));
        std::fs::create_dir(&directory)?;
    }
    let name: Vec<_> = "Ä-data-"
        .encode_utf16()
        .chain([0xd800])
        .chain(".txt".encode_utf16())
        .collect();
    let path = directory.join(OsString::from_wide(&name));
    std::fs::write(&path, b"test")?;
    let held = std::fs::File::open(&path)?;
    for target in [&path, &directory] {
        let output = Command::new(env!("CARGO_BIN_EXE_locksmith"))
            .arg(target)
            .output()?;
        assert_found_this_process(&output);
    }
    drop(held);
    dir.close()?;
    Ok(())
}

#[test]
fn cancelling_kill_keeps_the_file_owner_running() -> anyhow::Result<()> {
    use std::{io::Write, process::Stdio};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("held.txt");
    std::fs::write(&path, b"test")?;
    let held = std::fs::File::open(&path)?;
    let mut scanner = Command::new(env!("CARGO_BIN_EXE_locksmith"))
        .arg(&path)
        .arg("--kill")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    scanner
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(b"n\n")?;
    let output = scanner.wait_with_output()?;
    assert_found_this_process(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("Operation cancelled by user"));
    drop(held);
    dir.close()?;
    Ok(())
}

#[test]
fn missing_path_is_an_operational_failure() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing");
    for path in [missing.clone(), missing.join("child.txt")] {
        let result = Command::new(env!("CARGO_BIN_EXE_locksmith"))
            .arg(&path)
            .output()?;
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.starts_with(&format!("Error: Path does not exist: {}", path.display())),
            "{stderr}"
        );
    }
    dir.close()?;
    Ok(())
}

#[test]
fn invalid_names_and_opened_devices_are_not_missing_paths() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    for (path, message) in [
        (dir.path().join("invalid|name"), "Failed to open target"),
        (
            std::path::PathBuf::from(r"\\.\NUL"),
            "Target is not a disk file or directory",
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_locksmith"))
            .arg(&path)
            .output()?;
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.starts_with(&format!("Error: {message}: {}", path.display())),
            "{stderr}"
        );
    }
    dir.close()?;
    Ok(())
}

#[test]
fn help_and_argument_errors_have_expected_statuses() {
    let empty = Command::new(env!("CARGO_BIN_EXE_locksmith"))
        .arg("")
        .output()
        .unwrap();
    assert_eq!(empty.status.code(), Some(2));
    assert!(empty.stdout.is_empty());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("<PATH>"));

    let version = Command::new(env!("CARGO_BIN_EXE_locksmith"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        concat!("locksmith ", env!("CARGO_PKG_VERSION"))
    );
    assert!(
        Command::new(env!("CARGO_BIN_EXE_locksmith"))
            .arg("--help")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(
        Command::new(env!("CARGO_BIN_EXE_locksmith"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn scanning_the_cli_image_finds_an_external_holder_but_not_the_scanner() -> anyhow::Result<()> {
    let exe = env!("CARGO_BIN_EXE_locksmith");
    let _held = std::fs::File::open(exe)?;
    let child = Command::new(exe)
        .arg(exe)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let scanner = child.id();
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Unrelated directory watches can exhaust the budget after finding the holder.
    match output.status.code() {
        Some(0) => assert!(stderr.is_empty(), "{stderr}"),
        Some(2) => {
            let warning = "Warning: scan: Scan stopped at the timeout limit \
                           (16 timeouts in this scan). Results may be incomplete.";
            assert!(
                stderr.lines().eq([warning]),
                "Unexpected stderr: {stderr:?}"
            );
        }
        status => panic!("Unexpected scan status {status:?}: {stderr}"),
    }
    assert!(reports_pid(&stdout, std::process::id()), "{stdout}");
    assert!(!reports_pid(&stdout, scanner), "{stdout}");
    Ok(())
}
