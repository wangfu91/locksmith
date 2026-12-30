# Locksmith 🔒 [![Crates.io](https://img.shields.io/crates/v/win-locksmith.svg)](https://crates.io/crates/win-locksmith) [![Downloads](https://img.shields.io/crates/d/win-locksmith.svg)](https://crates.io/crates/win-locksmith) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Windows CLI that identifies processes using a file or directory, helping you investigate why it cannot be deleted or modified.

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

Locksmith lists other processes using the path. It excludes its own process,
including its executable, loaded DLLs and temporary handles. Other instances
of Locksmith can still appear. A scan can miss processes that exit, cannot
be accessed or have pending I/O. For example, a directory scan can miss a
process whose only open handle is stalled on a child path.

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
