# Locksmith 🔒 [![Crates.io](https://img.shields.io/crates/v/win-locksmith.svg)](https://crates.io/crates/win-locksmith) [![Downloads](https://img.shields.io/crates/d/win-locksmith.svg)](https://crates.io/crates/win-locksmith) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Windows CLI and Rust library that identify processes using a file or directory, helping you investigate why it cannot be deleted or modified.

## ✨ Features

- Find processes that have open handles to a specific file
- Find processes that have loaded a specific DLL/module
- Scan a directory and files below it
- Fast and lightweight command-line interface

## 📦 Installation

Locksmith runs on Windows. Install it from the Microsoft Store:

<a href="https://apps.microsoft.com/detail/9PF14DG43JH0">
  <img src="https://get.microsoft.com/images/en-us%20dark.svg" alt="Get it from Microsoft Store" width="200" />
</a>

Or install with Cargo, which requires [Rust and Cargo](https://www.rust-lang.org/tools/install):

```sh
cargo install win-locksmith
```

## Rust library

Starting with [0.2.0](CHANGELOG.md), Windows applications can call the
read-only scanner directly. For library-only use, disable the default
`cli` feature to skip `clap` and `colored`.

```toml
[dependencies]
win-locksmith = { version = "0.2", default-features = false }
```

The API also works with the default features enabled. This keeps
`cargo install win-locksmith` working for CLI users.

```toml
[dependencies]
win-locksmith = "0.2"
```

```rust
use std::io::ErrorKind;
use win_locksmith::{scan, ScanError};

fn main() -> Result<(), ScanError> {
    let report = match scan(r"C:\work\report.txt") {
        Ok(report) => report,
        Err(ScanError::Target { source, .. }) if source.kind() == ErrorKind::NotFound => {
            eprintln!("The file no longer exists");
            return Ok(());
        }
        Err(error) => return Err(error),
    };

    for process in &report.processes {
        let name = process.name().unwrap_or_default().to_string_lossy();
        println!("{} {name}", process.pid);
    }
    if report.has_warnings() {
        eprintln!("Some processes may be missing");
    }
    Ok(())
}
```

Run the [standalone example](examples/scan.rs) from this checkout on Windows.

```powershell
cargo run --no-default-features --example scan -- "C:\work\report.txt"
```

### Interpreting a scan

| Result | Meaning |
| --- | --- |
| `ScanError::InvalidPath` | The path is empty or contains a NUL character. |
| `ScanError::Target` | The file or directory could not be opened or resolved. Inspect `source.kind()` or `source.raw_os_error()`. |
| `ScanError::ScanFailed` | Both discovery stages failed. Inspect `handles` and `modules` separately. |
| `Ok(report)` | Check `report.has_warnings()` before interpreting an empty list. A single failed stage preserves matches from the other stage. |

`has_warnings()` covers incomplete scans, timeouts and skipped blocked checks.
`timeouts` counts new timeouts. `skipped_blocked_handles` counts checks skipped
because a worker was still querying the same object. Several handles can
refer to one object. Neither count alone sets `incomplete`. If `host_handles_skipped` is set,
a PID lookup was active or the scanner could not get a stable snapshot
after one retry.
The process name borrows the file name from `image_path`, including the
extension. Both are optional. Windows can reuse PIDs after a process exits.

The blocking API scans a file or a directory and its descendants. It returns
owned observations and never prompts or requests termination. A PID does
not prove that a process prevents deletion. Access restrictions and races
can hide matches even when a scan finishes.

Concurrent calls serialize within one library instance. Run scans off the UI
thread. An individual timeout can leave a worker holding a duplicate handle
until Windows returns. If the scan worker holds the last slot, a read-only
scan can retry an unstarted supplemental lookup after handle enumeration.
If all worker slots are occupied when a scan needs a worker, handle scanning stops
and the report is incomplete. See [worker lifetime](docs/architecture.md#embedded-scans)
before polling from a long-running application.

## 🚀 Usage

```text
Usage: locksmith.exe [OPTIONS] <PATH>

Arguments:
  <PATH>
          File or directory to check for processes using it

Options:
  -k, --kill
          Forcefully kill the processes locking the file (requires confirmation)

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

### Reading the results

Locksmith lists the processes it can identify. It may miss processes that exit during the scan, cannot be accessed, or have pending I/O. A directory scan can miss a process whose only open handle is stalled on a child path.

- If Locksmith finds a match, individual timeouts and skipped blocked checks stay silent.
- If no match is found and a check timed out or was skipped due to a pending query, Locksmith warns that the path may still be in use.
- If scanning stops early or a scan method fails, Locksmith warns even when it found matches. Warnings go to stderr.

### Using `--kill`

Locksmith scans again after you confirm. It only terminates processes from the original list that still match. It checks the process and target identities and requires exact path casing. A skipped handle provides no evidence for termination. If an original candidate
cannot be confirmed, it is left running and the command reports a failure
(exit code `1`). Other verified candidates remain eligible. An incomplete
confirmation scan cancels all termination (exit code `2`). A process can still release a file between the last check and termination.

Ordinary scans work on NTFS, ReFS, FAT32 and exFAT. Termination requires a reliable 128-bit file ID. If unavailable, as on many FAT32 and exFAT volumes, `--kill` exits before prompting.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, even if you cancelled termination. Individual checks may have timed out or been skipped. |
| `1` | Operation failed. |
| `2` | Scan incomplete, candidate identity unverifiable, or invalid arguments. Cancelling termination after an incomplete scan still returns `2`. |

### 📝 Examples

Finding processes locking a file:

```powershell
> locksmith "C:\Users\username\Desktop\important.txt"
Found 2 locker(s):

pid: 1234
name: notepad.exe
path: C:\Windows\System32\notepad.exe

pid: 5678
name: explorer.exe
path: C:\Windows\explorer.exe
```

Scanning a directory and the files below it:

```powershell
locksmith "C:\Users\username\Desktop\my-folder"
```

Forcefully terminating processes locking a file (requires confirmation):

```powershell
locksmith --kill "C:\Users\username\Desktop\important.txt"
```

**Warning:** Forcefully terminating processes can cause unsaved work to be lost.

## 🛠️ Building from Source

On Windows:

```sh
git clone https://github.com/wangfu91/locksmith
cd locksmith
cargo build --release
```

For Microsoft Store MSIX packaging, see [the packaging guide](packaging/msix/README.md).

## 📜 License

This project is licensed under the [MIT License](LICENSE).

## 🤝 Contributing

Start with the [scan design](docs/architecture.md) and [benchmark results](docs/benchmarks.md).

Contributions are welcome! Please feel free to submit a Pull Request.

## 🙏 Attribution

This project is a Rust port of the [File Locksmith module in Microsoft PowerToys](https://github.com/microsoft/PowerToys/tree/main/src/modules/FileLocksmith), originally implemented in C++.
