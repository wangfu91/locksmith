use anyhow::Context;
use std::{
    collections::HashSet,
    ffi::OsString,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    rc::Rc,
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, HANDLE, HMODULE,
        },
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            ProcessStatus::{EnumProcessModules, GetMappedFileNameW},
            Threading::{
                OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION,
                PROCESS_TERMINATE, PROCESS_VM_READ, QueryFullProcessImageNameW,
            },
        },
    },
    core::{Error, Owned, PWSTR},
};

use crate::{
    path_ext::{ScanMode, Target},
    string_ext,
};
#[cfg(test)]
use windows::Win32::System::ProcessStatus::GetModuleFileNameExW;

/// A process identity retained from discovery through display and termination.
/// The owning handle is private; raw copies only borrow it for system calls.
#[derive(Debug)]
pub struct Process {
    pub pid: u32,
    handle: Owned<HANDLE>,
    #[cfg(any(feature = "cli", test))]
    can_terminate: bool,
}

#[cfg(all(test, feature = "cli"))]
thread_local! {
    pub(crate) static IMAGE_PATH_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Process {
    /// Keep the handle opened during PID lookup for display. These matches never
    /// grant permission to terminate a process.
    pub fn from_read_only(pid: u32, handle: std::os::windows::io::OwnedHandle) -> Self {
        use std::os::windows::io::IntoRawHandle;
        // SAFETY: transfer sole ownership back to the Windows wrapper.
        Self {
            pid,
            handle: unsafe { Owned::new(HANDLE(handle.into_raw_handle())) },
            #[cfg(any(feature = "cli", test))]
            can_terminate: false,
        }
    }

    /// Falls back to the base scan rights if Windows denies termination access.
    pub fn open(
        pid: u32,
        rights: PROCESS_ACCESS_RIGHTS,
        mode: ScanMode,
    ) -> windows::core::Result<Self> {
        Self::open_with(pid, rights, mode, |access| {
            // SAFETY: a successful call returns a new handle transferred to its sole owner.
            unsafe { OpenProcess(access, false, pid).map(|raw| Owned::new(raw)) }
        })
    }

    /// Records termination access only if the request including that right succeeds.
    fn open_with(
        pid: u32,
        rights: PROCESS_ACCESS_RIGHTS,
        mode: ScanMode,
        mut open: impl FnMut(PROCESS_ACCESS_RIGHTS) -> windows::core::Result<Owned<HANDLE>>,
    ) -> windows::core::Result<Self> {
        let opened = if mode.requests_termination_access() {
            open(rights | PROCESS_TERMINATE).ok()
        } else {
            None
        };
        #[cfg(any(feature = "cli", test))]
        let can_terminate = opened.is_some();
        let handle = match opened {
            Some(handle) => handle,
            None => open(rights)?,
        };
        Ok(Self {
            pid,
            handle,
            #[cfg(any(feature = "cli", test))]
            can_terminate,
        })
    }

    /// Compare the retained process objects across scans. Windows may reuse a PID
    /// while the user is deciding whether to proceed.
    #[cfg(any(feature = "cli", test))]
    pub fn same_identity(&self, other: &Self) -> bool {
        // SAFETY: both owning process handles remain live through the comparison.
        unsafe {
            windows::Win32::Foundation::CompareObjectHandles(self.raw(), other.raw()).as_bool()
        }
    }

    pub fn is_running(h: &std::os::windows::io::OwnedHandle) -> bool {
        use std::os::windows::io::AsRawHandle;
        // Only used for handles opened with SYNCHRONIZE. Fail closed on errors.
        unsafe {
            windows::Win32::System::Threading::WaitForSingleObject(HANDLE(h.as_raw_handle()), 0)
                == windows::Win32::Foundation::WAIT_TIMEOUT
        }
    }

    pub fn raw(&self) -> HANDLE {
        *self.handle
    }

    pub fn image_path(&self) -> anyhow::Result<PathBuf> {
        #[cfg(all(test, feature = "cli"))]
        IMAGE_PATH_CALLS.set(IMAGE_PATH_CALLS.get() + 1);
        let units = string_ext::query_utf16(|buffer| {
            let mut length = buffer.len() as u32;
            // SAFETY: retained process handle and writable UTF-16 buffer are live.
            match unsafe {
                QueryFullProcessImageNameW(
                    self.raw(),
                    PROCESS_NAME_WIN32,
                    PWSTR(buffer.as_mut_ptr()),
                    &mut length,
                )
            } {
                Ok(()) => Ok(Some(length as usize)),
                Err(error) if error.code() == ERROR_INSUFFICIENT_BUFFER.into() => Ok(None),
                Err(error) => Err(error.into()),
            }
        })?;
        Ok(PathBuf::from(OsString::from_wide(&units)))
    }

    #[cfg(any(feature = "cli", test))]
    pub fn terminate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.can_terminate,
            "Termination access was unavailable when the process was discovered"
        );
        // SAFETY: this is the same owned handle used while discovering the match.
        unsafe { windows::Win32::System::Threading::TerminateProcess(self.raw(), 1) }
            .context("TerminateProcess failed")?;
        Ok(())
    }
}
/// Checks loaded modules in processes not excluded by the caller.
pub fn scan_process_modules(
    target: &Target,
    excluded_pids: &HashSet<u32>,
) -> anyhow::Result<Vec<Rc<Process>>> {
    let mut processes = Vec::new();
    for entry in process_snapshot()? {
        let pid = entry.th32ProcessID;
        if pid == 0 || excluded_pids.contains(&pid) {
            continue;
        }
        let process = match Process::open(
            pid,
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            target.scan_mode(),
        ) {
            Ok(process) => Rc::new(process),
            Err(_) => continue,
        };
        // A process may be protected or exit while its modules are queried.
        if enum_process_modules(&process, |path| target.matches(path)).unwrap_or(false) {
            processes.push(process);
        }
    }
    Ok(processes)
}
fn process_snapshot() -> anyhow::Result<Vec<PROCESSENTRY32W>> {
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)? };
    // SAFETY: the successful snapshot call creates a fresh owned handle.
    let snapshot = unsafe { Owned::new(raw) };
    let mut first = true;
    collect_snapshot(|entry| {
        if std::mem::replace(&mut first, false) {
            unsafe { Process32FirstW(*snapshot, entry) }
        } else {
            unsafe { Process32NextW(*snapshot, entry) }
        }
    })
}

fn collect_snapshot(
    mut next: impl FnMut(&mut PROCESSENTRY32W) -> windows::core::Result<()>,
) -> anyhow::Result<Vec<PROCESSENTRY32W>> {
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut entries = Vec::new();
    loop {
        match next(&mut entry) {
            Ok(()) => entries.push(entry),
            Err(error) if error.code() == ERROR_NO_MORE_FILES.into() => return Ok(entries),
            Err(error) => return Err(error.into()),
        }
    }
}

fn enum_process_modules(
    process: &Process,
    matches: impl FnMut(&Path) -> bool,
) -> anyhow::Result<bool> {
    let modules = query_modules(|buffer| {
        let mut needed = 0;
        // SAFETY: the live process handle and typed writable module array are valid.
        unsafe {
            EnumProcessModules(
                process.raw(),
                buffer.as_mut_ptr(),
                std::mem::size_of_val(buffer) as u32,
                &mut needed,
            )
        }?;
        Ok(needed as usize)
    })
    .context("EnumProcessModules failed")?;
    Ok(any_module_matches(
        modules,
        |module| mapped_module_path(&process.handle, module),
        matches,
    ))
}

/// Returns true on the first matching module path.
/// Skips modules whose paths cannot be queried.
fn any_module_matches(
    modules: impl IntoIterator<Item = HMODULE>,
    mut query_path: impl FnMut(HMODULE) -> anyhow::Result<PathBuf>,
    mut matches: impl FnMut(&Path) -> bool,
) -> bool {
    modules
        .into_iter()
        .any(|module| query_path(module).is_ok_and(|path| matches(&path)))
}

fn query_modules(
    mut query: impl FnMut(&mut [HMODULE]) -> anyhow::Result<usize>,
) -> anyhow::Result<Vec<HMODULE>> {
    const MAX_MODULES: usize = 65_536;
    let mut modules = vec![HMODULE::default(); 128];
    for _ in 0..8 {
        let bytes = query(&mut modules)?;
        anyhow::ensure!(
            bytes.is_multiple_of(std::mem::size_of::<HMODULE>()),
            "Module list returned a partial record"
        );
        let count = bytes / std::mem::size_of::<HMODULE>();
        anyhow::ensure!(
            count <= MAX_MODULES,
            "Module list exceeds the capacity limit"
        );
        if count <= modules.len() {
            modules.truncate(count);
            return Ok(modules);
        }
        let next = count
            .saturating_add(count / 4)
            .max(modules.len() * 2)
            .min(MAX_MODULES);
        modules.try_reserve_exact(next - modules.len())?;
        modules.resize(next, HMODULE::default());
    }
    anyhow::bail!("Module list exceeded the retry limit")
}
/// Ask for the existing mapping's name; never reopen a foreign loader path.
fn mapped_module_path(process: &Owned<HANDLE>, module: HMODULE) -> anyhow::Result<PathBuf> {
    let buffer = string_ext::query_utf16(|buffer| {
        // SAFETY: the process handle is live; the API queries the remote address,
        // rather than dereferencing it in this process. The output slice is valid.
        let length = unsafe { GetMappedFileNameW(**process, module.0, buffer) } as usize;
        if length == 0 {
            let error = Error::from_thread();
            // Windows versions can report truncation as a zero-length failure,
            // in addition to the documented full-buffer length return.
            if error.code() == ERROR_INSUFFICIENT_BUFFER.into() {
                return Ok(None);
            }
            return Err(error.into());
        }
        Ok((length < buffer.len()).then_some(length))
    });
    match buffer {
        Ok(units) => Ok(PathBuf::from(OsString::from_wide(&units))),
        Err(error)
            if error
                .downcast_ref::<Error>()
                .is_some_and(|error| error.code() == ERROR_MORE_DATA.into()) =>
        {
            // Some PSAPI implementations use a fixed internal name buffer even
            // when the caller provides more space. Query that same mapping via
            // NT instead; never fall back to opening a foreign filename.
            crate::nt_ext::mapped_file_name(process, module.0)
                .context("Native mapped filename query failed")
        }
        Err(error) => Err(error.context("GetMappedFileNameW failed")),
    }
}

#[cfg(test)]
/// Returns the full file path reported by the loader for a module or,
/// when no module is supplied, the process executable.
fn module_file_path(
    process_handle: &Owned<HANDLE>,
    module: Option<HMODULE>,
) -> anyhow::Result<PathBuf> {
    let buffer = string_ext::query_utf16(|buffer| {
        let length =
            unsafe { GetModuleFileNameExW(Some(**process_handle), module, buffer) } as usize;
        if length == 0 {
            return Err(Error::from_thread().into());
        }
        Ok((length < buffer.len()).then_some(length))
    })
    .context("GetModuleFileNameExW failed")?;
    Ok(PathBuf::from(OsString::from_wide(&buffer)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

    #[test]
    fn mapped_dll_path_is_complete_after_multiple_real_buffer_retries() {
        use std::os::windows::ffi::OsStrExt;
        use windows::{Win32::System::LibraryLoader::LoadLibraryW, core::HSTRING};
        struct TestTree(PathBuf);
        impl Drop for TestTree {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root =
            std::env::temp_dir().join(format!("locksmith-long-module-{}", std::process::id()));
        // Ownership of cleanup begins only after creating a new, dedicated directory.
        std::fs::create_dir(&root).unwrap();
        let tree = TestTree(root);
        let mut directory = tree.0.canonicalize().unwrap();
        for index in 0..9 {
            directory.push(format!("层级{index}-{}", "目录".repeat(35)));
            std::fs::create_dir(&directory).unwrap();
        }
        let dll = directory.join(format!("locksmith-test-{}.dll", std::process::id()));
        let source = PathBuf::from(std::env::var_os("WINDIR").unwrap())
            .join("System32")
            .join("version.dll");
        // Load only a trusted local Windows DLL copied into our isolated test tree.
        std::fs::copy(source, &dll).unwrap();
        let raw = unsafe { LoadLibraryW(&HSTRING::from(dll.as_path())) }.unwrap();
        // SAFETY: LoadLibraryW returned a new reference, released by Owned<HMODULE>.
        let module = unsafe { Owned::new(raw) };
        let process = Process::open(
            std::process::id(),
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            ScanMode::ReadOnly,
        )
        .unwrap();
        let mapped = mapped_module_path(&process.handle, *module).unwrap();
        assert!(mapped.as_os_str().encode_wide().count() > 520);
        let target = Target::open(&dll).unwrap();
        assert!(target.matches(&mapped));
        let scan = enum_process_modules(&process, |path| target.matches(path)).unwrap();
        assert!(scan);
        drop(target);
        drop(module);
    }

    #[test]
    fn module_queries_stop_after_first_confirmed_match() {
        let modules = [
            HMODULE(std::ptr::without_provenance_mut(17)),
            HMODULE(std::ptr::without_provenance_mut(42)),
        ];
        let mut queried = Vec::new();
        let scan = any_module_matches(
            modules,
            |module| {
                queried.push(module.0 as usize);
                Ok(PathBuf::from("target.dll"))
            },
            |_| true,
        );
        assert!(scan);
        assert_eq!(queried, [17]);
    }

    #[test]
    fn termination_uses_retained_handle_not_a_pid_lookup() {
        use std::{
            os::windows::process::CommandExt,
            process::{Child, Command},
        };
        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = ChildGuard(
            Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Start-Sleep -Seconds 60",
                ])
                .creation_flags(0x08000000)
                .spawn()
                .unwrap(),
        );
        let mut target = Target::open(std::env::current_exe().unwrap()).unwrap();
        target.prepare_for_termination().unwrap();
        let mut process = Process::open(
            child.0.id(),
            PROCESS_QUERY_LIMITED_INFORMATION,
            target.scan_mode(),
        )
        .unwrap();
        assert_eq!(
            process
                .image_path()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_lowercase(),
            "powershell.exe"
        );
        // Deliberately invalidate the stored PID: termination must still use the
        // original child handle, and must never try to open this sentinel PID.
        process.pid = u32::MAX;
        process.terminate().unwrap();
        assert!(!child.0.wait().unwrap().success());
    }

    #[test]
    fn module_failure_preserves_successes_and_continues() {
        let modules = [
            HMODULE(std::ptr::without_provenance_mut(1)),
            HMODULE(std::ptr::without_provenance_mut(2)),
            HMODULE(std::ptr::without_provenance_mut(3)),
        ];
        let scan = any_module_matches(
            modules,
            |module| match module.0 as usize {
                2 => anyhow::bail!("module unloaded"),
                number => Ok(PathBuf::from(format!("module{number}.dll"))),
            },
            |path| path == Path::new("module3.dll"),
        );
        assert!(scan);
    }

    #[test]
    fn empty_module_list_never_queries_a_path() {
        assert!(!any_module_matches(
            [],
            |_| panic!("unexpected path query"),
            |_| panic!("unexpected path comparison"),
        ));
    }

    #[test]
    fn nonmatching_module_paths_return_false_after_checking_all_modules() {
        let mut checked = 0;
        let matched = any_module_matches(
            [HMODULE::default(); 2],
            |_| Ok(PathBuf::from("other.dll")),
            |path| {
                checked += 1;
                path == Path::new("target.dll")
            },
        );
        assert!(!matched);
        assert_eq!(checked, 2);
    }

    #[test]
    fn typed_module_array_retries_and_rejects_bad_lengths() {
        let mut attempts = 0;
        let modules = query_modules(|buffer| {
            attempts += 1;
            if attempts == 1 {
                return Ok(512 * std::mem::size_of::<HMODULE>());
            }
            buffer[0] = HMODULE(17usize as *mut _);
            buffer[1] = HMODULE(99usize as *mut _);
            Ok(2 * std::mem::size_of::<HMODULE>())
        })
        .unwrap();
        assert_eq!(
            modules
                .iter()
                .map(|module| module.0 as usize)
                .collect::<Vec<_>>(),
            [17, 99]
        );
        assert_eq!(attempts, 2);
        assert!(query_modules(|_| Ok(1)).is_err());
        assert!(query_modules(|_| Ok(usize::MAX)).is_err());
        assert!(query_modules(|_| Ok(0)).unwrap().is_empty());
    }

    #[test]
    fn snapshot_retains_single_first_and_last_entries() {
        for expected in [vec![17], vec![17, 42, 99]] {
            let mut ids = expected.iter();
            let entries = collect_snapshot(|entry| match ids.next() {
                Some(&pid) => {
                    entry.th32ProcessID = pid;
                    Ok(())
                }
                None => Err(Error::from_hresult(ERROR_NO_MORE_FILES.into())),
            })
            .unwrap();
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| entry.th32ProcessID)
                    .collect::<Vec<_>>(),
                expected
            );
        }
        assert!(
            collect_snapshot(|_| Err(Error::from_hresult(
                windows::Win32::Foundation::ERROR_ACCESS_DENIED.into()
            )))
            .is_err()
        );
    }

    #[test]
    fn live_snapshot_includes_this_process() {
        assert!(
            process_snapshot()
                .unwrap()
                .iter()
                .any(|entry| entry.th32ProcessID == std::process::id())
        );
    }

    #[test]
    fn mapped_executable_and_dll_match_existing_file_names() {
        let pid = std::process::id();
        let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
            .unwrap();
        // SAFETY: the successful call returned a new owned process handle.
        let process = unsafe { Owned::new(raw) };
        let mut modules = [HMODULE::default(); 1024];
        let mut needed = 0;
        unsafe {
            EnumProcessModules(
                *process,
                modules.as_mut_ptr(),
                std::mem::size_of_val(&modules) as u32,
                &mut needed,
            )
        }
        .unwrap();
        assert!(needed as usize <= std::mem::size_of_val(&modules));
        let modules = &modules[..needed as usize / std::mem::size_of::<HMODULE>()];
        assert!(modules.len() >= 2);
        for &module in modules.iter().take(2) {
            let loader_path = module_file_path(&process, Some(module)).unwrap();
            // This control explicitly opens our own known executable/DLL, not a foreign path.
            let expected = crate::path_ext::win32_path_to_nt_path(loader_path).unwrap();
            assert_eq!(mapped_module_path(&process, module).unwrap(), expected);
            assert_eq!(
                crate::nt_ext::mapped_file_name(&process, module.0).unwrap(),
                expected
            );
        }
        assert!(mapped_module_path(&process, HMODULE::default()).is_err());
        assert!(crate::nt_ext::mapped_file_name(&process, std::ptr::null()).is_err());
    }

    #[test]
    fn live_module_scan_finds_this_executable() {
        let target = Target::open(std::env::current_exe().unwrap()).unwrap();
        let scan = scan_process_modules(&target, &HashSet::new()).unwrap();
        assert!(scan.iter().any(|process| process.pid == std::process::id()));
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    use windows::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    #[test]
    fn read_only_skips_termination_access_and_denial_falls_back_to_query_rights() {
        let pid = std::process::id();
        let rights = PROCESS_QUERY_LIMITED_INFORMATION;
        let mut target = Target::open(std::env::current_exe().unwrap()).unwrap();
        let read_only = target.scan_mode();
        target.prepare_for_termination().unwrap();
        for (mode, expected) in [
            (read_only, vec![rights]),
            (target.scan_mode(), vec![rights | PROCESS_TERMINATE, rights]),
        ] {
            let mut attempts = Vec::new();
            let process = Process::open_with(pid, rights, mode, |access| {
                attempts.push(access);
                if access != rights {
                    return Err(Error::from_hresult(
                        windows::Win32::Foundation::E_ACCESSDENIED,
                    ));
                }
                // SAFETY: only query rights are requested and the fresh handle has one owner.
                unsafe { OpenProcess(access, false, pid).map(|raw| Owned::new(raw)) }
            })
            .unwrap();
            assert_eq!(attempts, expected);
            assert!(!process.can_terminate);
            assert!(process.image_path().is_ok());
        }
    }
    #[test]
    fn read_only_identity_cannot_terminate_and_needs_synchronize() {
        let pid = std::process::id();
        let limited =
            Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION, ScanMode::ReadOnly).unwrap();
        let retained = Process::open(
            pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            ScanMode::ReadOnly,
        )
        .unwrap();
        assert!(limited.same_identity(&retained));
        use std::os::windows::io::BorrowedHandle;
        let duplicate = |p: &Process| {
            unsafe { BorrowedHandle::borrow_raw(p.raw().0) }
                .try_clone_to_owned()
                .unwrap()
        };
        assert!(!Process::is_running(&duplicate(&limited)));
        assert!(Process::is_running(&duplicate(&retained)));
        let supplemental = Process::from_read_only(pid, duplicate(&retained));
        assert!(!supplemental.can_terminate);
        assert!(!limited.can_terminate);

        assert!(!retained.can_terminate);
    }
}
