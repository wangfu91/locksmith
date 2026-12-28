# Changelog

## 0.2.0

### Rust library

- Call `win_locksmith::scan` to find processes using a file or directory.
  The [example](examples/scan.rs) shows how to handle missing process paths,
  partial results and `ScanError`.
- Use `default-features = false` to omit CLI dependencies. The existing
  `cargo install win-locksmith` command still installs the CLI.

### Scanning and CLI

- A stalled handle query no longer holds up the entire scan indefinitely.
  The scanner defers other potentially blocked handles and can ask Windows
  for additional matches during read-only scans.
- Repeated scans retry a handle snapshot once if a worker releases a duplicate
  during enumeration. Check `ScanReport::has_warnings()` before relying on
  an empty result.
- The CLI warns when a scan stops early and returns exit code `2` for
  incomplete scans. See the [exit codes](README.md#exit-codes) for details.
- After confirmation, `--kill` checks that the same processes still use the
  original target. It refuses termination when file identity cannot be
  verified, including on many FAT32 and exFAT volumes.
