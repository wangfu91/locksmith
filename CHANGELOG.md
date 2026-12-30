# Changelog

## 0.2.0

### Scanning and CLI

- Scans exclude the running Locksmith process. A separate instance can
  still appear in the results.
- A stalled handle query no longer holds up the entire scan indefinitely.
  The scanner defers other potentially blocked handles and can ask Windows
  for additional matches during read-only scans.
- Repeated handles for a known blocked object can be skipped without using
  another timeout, including during confirmation.
- The CLI warns when a scan stops early and returns exit code `2` for
  incomplete scans. See the [exit codes](README.md#exit-codes) for details.
- After confirmation, `--kill` checks that the same processes still use the
  original target. It refuses termination when file identity cannot be
  verified, including on many FAT32 and exFAT volumes.
