# Working on Locksmith

Locksmith is a Windows CLI for identifying processes using files and directories.

Read the [scan design](docs/architecture.md) before changing how the program
discovers or terminates processes. The [README](README.md) describes the CLI
contract, including warnings and exit codes.

## Local checks

Run the same checks as [Windows CI](.github/workflows/rust.yml) from the
repository root.

### Rust checks

Use stable Rust with rustfmt and Clippy installed.

```powershell
cargo fmt --all -- --check
cargo build --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --all-features --locked
cargo doc --locked --no-deps --document-private-items
```

### Windows integration tests

Use Python 3.12 and a local NTFS temporary directory. Build the CLI first
and run the test drivers one at a time.

```powershell
python -B tests/test_kill_revalidation.py
python -B tests/stalled_handles.py target/debug/locksmith.exe
python -B tests/kill_revalidation.py target/debug/locksmith.exe
```

### MSIX packaging tests

Use the Windows SDK with MakeAppx installed.

```powershell
.\packaging\msix\Test-Build-Msix.ps1
```

These tests verify that packaging uses the freshly built executable when
Cargo's target directory is overridden through environment variables or
configuration files.

## Reviewing changes

- For scan changes, test both a blocked target and a target behind unrelated
  blocked handles. Check the returned processes, stderr and exit status together.
- Exercise termination only with disposable processes and files created for the
  test. Check cancellation, target replacement and an incomplete confirmation scan.
- When a design decision changes, update its rationale and link to the relevant
  tests or [measurements](docs/benchmarks.md).
- Publish aggregate results without local paths, account names, process IDs
  or raw handle dumps.

## Documentation

- Write documentation in English.
- Keep Rustdoc focused on behavior and constraints.
- Explain unsafe calls next to the code that upholds their safety requirements.
- Update the README when CLI behavior, options, warnings or exit codes change.

## Release validation

Before preparing a release, review the [MSIX packaging guide](packaging/msix/README.md)
and verify the following.

- Run the local checks above.
- Run release tests with the same static CRT configuration used for MSIX builds.
- Build both x64 and ARM64 MSIX packages.
- Verify the CLI and MSIX versions against the packaging guide.
- Validate installation, execution aliases, scanning and cancellation in
  Windows Sandbox.
- Run the Windows App Certification Kit (WACK).
- Verify the crates.io package with `cargo publish --dry-run --locked`.

Cross-compilation alone does not establish runtime compatibility on ARM64.
Report any validation steps that could not be completed.

## Release safety

Creating a version tag matching `v*` and pushing it to GitHub triggers the
[crates.io publishing workflow](.github/workflows/publish.yml).

Do not push release tags, publish to crates.io, or submit packages to
Microsoft Store without explicit approval.
