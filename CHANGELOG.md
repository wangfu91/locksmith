# Changelog

All notable changes to Locksmith are documented in this file.

## [0.2.0]

### Added

- Microsoft Store packaging for Windows x64 and ARM64.
- Supplemental file usage queries to recover potential matches when
  handle queries stall during read-only scans.

### Changed

- Scans now exclude the running Locksmith process. Other instances of
  Locksmith can still appear in the results.
- Scans can continue past blocked handle queries and avoid waiting
  repeatedly on the same blocked object.
- Scan warnings now distinguish individual timeouts from incomplete scans.
- Incomplete scans return exit code `2`, even when matches are found.
  See [exit codes](README.md#exit-codes) for details.

### Safety

- `--kill` now verifies that the original processes still use the same
  target after confirmation.
- Newly discovered processes are never terminated.
- An incomplete confirmation scan cancels all termination.
- `--kill` refuses to proceed when the target's file identity cannot be
  verified, including on many FAT32 and exFAT volumes.

[0.2.0]: https://github.com/wangfu91/locksmith/compare/v0.1.3...v0.2.0
