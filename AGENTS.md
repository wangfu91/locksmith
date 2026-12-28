# Working on Locksmith

Locksmith is a Windows CLI and Rust library. Read [the scan design](docs/architecture.md)
before changing how the program discovers or terminates processes. The
[README](README.md) describes the CLI contract, including warnings and exit codes.

## Local checks

Run the same checks as [Windows CI](.github/workflows/rust.yml) from the repository root
with stable Rust, rustfmt and Clippy installed.

```powershell
cargo fmt --all -- --check
cargo build --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --all-features --locked
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --no-default-features --locked
```

For documentation changes, run `cargo doc --locked --no-deps --document-private-items`.
Write documentation in English. Keep Rustdoc focused on behavior and constraints.
Explain unsafe calls next to the code that upholds their safety requirements.

## Reviewing changes

- For scan changes, test both a blocked target and a target behind unrelated
  blocked handles. Check the returned processes, stderr and exit status together.
- Exercise termination only with disposable processes and files created for the
  test. Check cancellation, target replacement and an incomplete confirmation scan.
- When a design decision changes, update its rationale and link to the relevant
  tests or [measurements](docs/benchmarks.md). Publish aggregate results without
  local paths, account names, process IDs or raw handle dumps.
