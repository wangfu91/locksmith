# Locksmith 🔒

[![Crates.io](https://img.shields.io/crates/v/win-locksmith.svg)](https://crates.io/crates/win-locksmith)
[![Downloads](https://img.shields.io/crates/d/win-locksmith.svg)](https://crates.io/crates/win-locksmith)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A lightweight Windows command-line tool that helps you find out which processes are using a file or directory.

If Windows refuses to delete, rename, or modify a file because it is in use, Locksmith can help you identify the processes involved.

## Features

- Find processes with open file or directory handles.
- Identify processes that have loaded a specific executable or DLL.
- Scan a directory and its contents recursively.
- Display process IDs, executable names, and full executable paths.
- Optionally terminate matching processes after confirmation.

## Installation

### Microsoft Store

<a href="https://apps.microsoft.com/detail/9PF14DG43JH0">
  <img src="https://get.microsoft.com/images/en-us%20dark.svg" alt="Get it from Microsoft Store" width="200" />
</a>

Once installed, run `locksmith` from PowerShell, Command Prompt, or Windows Terminal.

### Cargo

If you have [Rust and Cargo](https://www.rust-lang.org/tools/install) installed, run the following command.

```powershell
cargo install win-locksmith
```

## Usage

```text
locksmith [OPTIONS] <PATH>
```

### Find processes using a file

```powershell
locksmith "C:\Users\username\Desktop\important.txt"
```

Example output

```text
Found 2 locker(s) in 0.12s:

pid: 1234
name: notepad.exe
path: C:\Windows\System32\notepad.exe

pid: 5678
name: explorer.exe
path: C:\Windows\explorer.exe
```

### Find processes using a directory

```powershell
locksmith "C:\Users\username\Desktop\my-folder"
```

Locksmith checks the directory itself and the files and directories beneath it.

### Find processes using a DLL

```powershell
locksmith "C:\Windows\System32\user32.dll"
```

### Terminate matching processes

> [!WARNING]
> Forcefully terminating a process can cause data loss. Save your work and close applications normally whenever possible.

```powershell
locksmith --kill "C:\Users\username\Desktop\important.txt"
```

Locksmith displays the matching processes and asks for confirmation before terminating them.

After confirmation, Locksmith scans the target again and checks the following conditions.

- The target is still the same file or directory.
- Each process is still the same process identified during the initial scan.
- Each process still uses the target, with matching path casing.

Newly discovered processes are never terminated. If an original candidate cannot be verified during the confirmation scan, Locksmith leaves it running and reports a failure. Other verified candidates remain eligible for termination.

If the confirmation scan is incomplete, Locksmith cancels all termination.

### Command-line options

| Option | Description |
|---|---|
| `-k`, `--kill` | Terminate matching processes after confirmation. |
| `-h`, `--help` | Display help information. |
| `-V`, `--version` | Display the installed version. |

## Understanding the results

Locksmith reports processes using the specified path at the time of the scan.

It excludes its own process, including its executable, loaded modules, and temporary handles. Other running instances of Locksmith may still appear in the results.

### No matches

If the scan completes without finding a matching process or encountering a relevant warning, Locksmith reports the following message.

```text
No locker found
```

### Scan warnings

Some Windows handle queries can block indefinitely. Locksmith limits how long it waits for these queries so that a single blocked handle does not prevent the scan from completing.

If no matching process is found and some checks timed out, you may see this warning.

```text
Warning: scan: Some checks timed out. A process may still be using this path.
```

If the scan reaches its timeout limit, you may see this warning.

```text
Warning: scan: Scan stopped at the timeout limit (16 timeouts in this scan). Results may be incomplete.
```

Locksmith follows these reporting rules.

- When matches are found, individual timeouts and skipped blocked checks remain silent.
- When no matches are found, Locksmith warns about timed-out or skipped checks that may have affected the results.
- When scanning stops early or a scan method fails, Locksmith warns even if matches were found.

Process results are written to standard output (`stdout`). Scan warnings and the `No locker found` message are written to standard error (`stderr`).

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan completed, including when no matches were found or termination was cancelled. Individual checks may have timed out or been skipped. |
| `1` | The operation failed, such as when the target could not be opened or a process could not be terminated. |
| `2` | The scan was incomplete, a candidate's identity could not be verified during scanning, or the command-line arguments were invalid. |

Cancelling termination after an incomplete scan still returns exit code `2`.

## Limitations

Locksmith provides a best-effort view of file and directory usage.

- **Results can change.** Processes may exit, open files, or release handles during or immediately after a scan.
- **An open file may still be deletable.** Windows allows applications to open files with different sharing permissions. A reported process may permit deletion or modification.
- **Some processes may be inaccessible.** Windows permissions and protected processes can prevent Locksmith from inspecting certain handles or modules.
- **Blocked queries can affect results.** Pending I/O may prevent a handle from being identified. A directory scan can miss a process whose only open handle is blocked on a child path.
- **Hard links are path-sensitive.** Different hard-link paths to the same file can produce different results.

An empty result does not guarantee that Windows will allow the operation you are trying to perform.

### File system support

Read-only scans work on NTFS, ReFS, FAT32, and exFAT.

The `--kill` option requires a reliable 128-bit file ID to verify the target's identity. If the file system cannot provide one, as is common on FAT32 and exFAT volumes, Locksmith exits before prompting for confirmation.

Even after successful verification, a process may release the file between the final check and termination.

## Building from source

On Windows, install [Rust and Cargo](https://www.rust-lang.org/tools/install), then run the following commands.

```powershell
git clone https://github.com/wangfu91/locksmith.git
cd locksmith
cargo build --release --locked
```

The compiled executable is available at `target\release\locksmith.exe`.

For Microsoft Store packaging, see the [MSIX packaging guide](packaging/msix/README.md).

## Contributing

Contributions are welcome. Before making changes to the scanning or termination logic, review the following documents.

- [Architecture and scan design](docs/architecture.md)
- [Performance benchmarks](docs/benchmarks.md)
- [Development and testing guidelines](AGENTS.md)

## Attribution

Locksmith is a Rust port of the [File Locksmith module in Microsoft PowerToys](https://github.com/microsoft/PowerToys/tree/main/src/modules/FileLocksmith), originally implemented in C++.

## License

Licensed under the [MIT License](LICENSE).
