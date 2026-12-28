use anyhow::{Context, anyhow};
use std::{
    ffi::OsStr,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use windows::{
    Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND},
    Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TYPE_DISK, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFileType, OPEN_EXISTING,
    },
    core::{HSTRING, Owned},
};

use crate::handle_ext::handle_to_nt_path;

pub type FileId = (u64, [u8; 16]);

/// Scan policy and the target identity required for termination checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScanMode {
    /// Reports matches without requesting termination rights.
    ReadOnly,
    /// Checks candidates against a target with a verified file ID.
    #[cfg_attr(
        not(any(feature = "cli", test)),
        expect(dead_code, reason = "Only the CLI prepares termination targets")
    )]
    ForTermination { file_id: FileId },
}

impl ScanMode {
    /// Whether the scanner may report its own process.
    pub(crate) fn includes_host(self) -> bool {
        matches!(self, Self::ReadOnly)
    }

    /// Whether a stalled scan may add display-only PID matches.
    pub(crate) fn allows_supplemental_lookup(self) -> bool {
        matches!(self, Self::ReadOnly)
    }

    /// Whether to try opening processes with termination rights.
    pub(crate) fn requests_termination_access(self) -> bool {
        matches!(self, Self::ForTermination { .. })
    }
}

/// Matching rules copied to the worker so it can finish independently of the
/// original target handle.
#[derive(Clone)]
pub struct Matcher {
    reference: Vec<u16>,
    mode: ScanMode,
    is_directory: bool,
}
/// Keeps the original file or directory open across scans. Reopening the same
/// path after confirmation may yield a different object.
pub struct Target {
    pub(crate) requested_path: PathBuf,
    pub nt_path: PathBuf,
    pub matcher: Matcher,
    /// PID lookup cannot tell which hard link a process opened. Only use it
    /// when the target has a single name.
    pub single_link: bool,

    handle: Owned<windows::Win32::Foundation::HANDLE>,
}

fn open_error(path: &Path, error: windows::core::Error) -> anyhow::Error {
    let message = if error.code() == ERROR_FILE_NOT_FOUND.into()
        || error.code() == ERROR_PATH_NOT_FOUND.into()
    {
        "Path does not exist"
    } else {
        "Failed to open target"
    };
    anyhow::Error::new(error).context(format!("{message}: {}", path.display()))
}

impl Target {
    pub fn open(win32_path: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::open_until(win32_path.as_ref(), None)
    }

    pub fn open_until(
        win32_path: &Path,
        deadline: Option<std::time::Instant>,
    ) -> anyhow::Result<Self> {
        let check = || {
            anyhow::ensure!(
                deadline.is_none_or(|end| std::time::Instant::now() < end),
                "Target lookup expired"
            );
            Ok::<_, anyhow::Error>(())
        };
        check()?;
        // SAFETY: the path remains live for the call and no optional pointers are supplied.
        let handle = unsafe {
            CreateFileW(
                &HSTRING::from(win32_path),
                0u32,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(|error| open_error(win32_path, error))?;

        if handle.is_invalid() {
            return Err(anyhow!("CreateFileW failed"));
        }

        // SAFETY: CreateFileW returned a new handle owned exclusively by this scope.
        let safe_handle = unsafe { Owned::new(handle) };

        check()?;
        let file_type = unsafe { GetFileType(*safe_handle) };
        if file_type != FILE_TYPE_DISK {
            return Err(anyhow!(
                "Target is not a disk file or directory: {}",
                win32_path.display()
            ));
        }

        check()?;
        let nt_path = handle_to_nt_path(&safe_handle)
            .with_context(|| format!("Failed to resolve NT path: {}", win32_path.display()))?;
        anyhow::ensure!(!nt_path.as_os_str().is_empty(), "Target has no native path");
        check()?;
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(*safe_handle, &mut information) }
            .with_context(|| format!("Cannot query target attributes: {}", win32_path.display()))?;
        let reference = nt_path.as_os_str().encode_wide().collect();
        Ok(Self {
            requested_path: win32_path.to_owned(),

            nt_path,
            matcher: Matcher {
                reference,
                mode: ScanMode::ReadOnly,
                is_directory: information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
            },
            single_link: information.nNumberOfLinks == 1,
            handle: safe_handle,
        })
    }

    /// Matches a file or directory subtree, requiring exact case for termination.
    pub fn matches(&self, subject: impl AsRef<OsStr>) -> bool {
        if subject.as_ref() == self.nt_path.as_os_str() {
            return true;
        }
        self.matcher.matches(subject)
    }

    /// Returns the same mode used by the worker's matching rules.
    pub fn scan_mode(&self) -> ScanMode {
        self.matcher.mode
    }

    /// Enables termination checks only after acquiring the target's file ID.
    #[cfg(any(feature = "cli", test))]
    pub fn prepare_for_termination(&mut self) -> anyhow::Result<()> {
        let file_id = file_id(self.handle())
            .context("Cannot safely terminate processes without a target file ID")?;
        self.matcher.mode = ScanMode::ForTermination { file_id };
        Ok(())
    }

    /// Reopen the requested path and compare its NT path and file ID with the
    /// original. Keep the returned target alive through the termination request.
    #[cfg(any(feature = "cli", test))]
    pub fn verify_path(&self) -> anyhow::Result<Self> {
        let mut fresh = Self::open(&self.requested_path)?;
        fresh.prepare_for_termination()?;
        self.verify_identity(&fresh)?;
        Ok(fresh)
    }

    /// Requires two prepared targets with the same file ID and exact NT path.
    #[cfg(any(feature = "cli", test))]
    pub fn verify_identity(&self, fresh: &Self) -> anyhow::Result<()> {
        anyhow::ensure!(
            matches!(self.scan_mode(), ScanMode::ForTermination { .. })
                && self.scan_mode() == fresh.scan_mode()
                && self.nt_path == fresh.nt_path,
            "Target identity changed or could not be verified"
        );
        Ok(())
    }
    pub fn handle(&self) -> windows::Win32::Foundation::HANDLE {
        *self.handle
    }
}

pub fn file_id(handle: windows::Win32::Foundation::HANDLE) -> anyhow::Result<FileId> {
    // The legacy 64-bit index is not unique on ReFS.
    let mut info = FILE_ID_INFO::default();
    // SAFETY: live file and writable, correctly sized FILE_ID_INFO.
    unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    }
    .context("FileIdInfo failed")?;
    let id = info.FileId.Identifier;
    (id != [0; 16] && id != [255; 16])
        .then_some((info.VolumeSerialNumber, id))
        .context("Invalid file identifier")
}

impl Matcher {
    /// Requires a matching file ID for a termination target, except for directory scans.
    pub fn accepts_handle(
        &self,
        handle: windows::Win32::Foundation::HANDLE,
    ) -> anyhow::Result<bool> {
        match self.mode {
            ScanMode::ForTermination { file_id: expected } if !self.is_directory => {
                Ok(file_id(handle)? == expected)
            }
            _ => Ok(true),
        }
    }
    /// Matches a file or directory subtree, requiring exact case for termination.
    pub fn matches(&self, subject: impl AsRef<OsStr>) -> bool {
        let units: Vec<_> = subject.as_ref().encode_wide().collect();
        // Destructive scans cannot assume a case-insensitive namespace.
        if matches!(self.mode, ScanMode::ForTermination { .. })
            && !units.starts_with(&self.reference)
        {
            return false;
        }
        (self.is_directory || self.reference.len() == units.len())
            && matches_wide(&self.reference, &units)
    }
}
#[cfg(test)]
pub fn win32_path_to_nt_path(path: impl AsRef<Path>) -> anyhow::Result<PathBuf> {
    Ok(Target::open(path)?.nt_path)
}

#[cfg(test)]
fn is_same_or_ancestor_of(
    reference_path: impl AsRef<OsStr>,
    subject_path: impl AsRef<OsStr>,
) -> bool {
    let reference: Vec<_> = reference_path.as_ref().encode_wide().collect();
    let subject: Vec<_> = subject_path.as_ref().encode_wide().collect();
    matches_wide(&reference, &subject)
}

/// Compare UTF-16 paths case-insensitively at component boundaries. For example,
/// a directory named `logs` includes `logs\today` but excludes `logs-old`.
fn matches_wide(reference: &[u16], subject: &[u16]) -> bool {
    if reference.is_empty() {
        return subject.is_empty();
    }
    let Some(prefix) = subject.get(..reference.len()) else {
        return false;
    };
    // The binding represents the lengths as i32.
    if reference.len() > i32::MAX as usize {
        return false;
    }
    // SAFETY: the slices provide readable UTF-16 units and checked API lengths.
    if unsafe { windows::Win32::Globalization::CompareStringOrdinal(reference, prefix, true) }
        != windows::Win32::Globalization::CSTR_EQUAL
    {
        return false;
    }
    reference.len() == subject.len()
        || reference.last() == Some(&0x5c)
        || subject.get(reference.len()) == Some(&0x5c)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};

    #[test]
    fn open_failures_keep_the_native_cause_and_distinguish_missing_paths() {
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
        let path = Path::new("fixture.txt");
        for (code, message) in [
            (ERROR_FILE_NOT_FOUND, "Path does not exist"),
            (ERROR_PATH_NOT_FOUND, "Path does not exist"),
            (ERROR_ACCESS_DENIED, "Failed to open target"),
            (ERROR_SHARING_VIOLATION, "Failed to open target"),
        ] {
            let native = windows::core::Error::from_hresult(code.into());
            let error = open_error(path, native.clone());
            assert_eq!(
                format!("{error:#}"),
                format!("{message}: fixture.txt: {native}")
            );
            assert_eq!(crate::io_error(error).raw_os_error(), Some(code.0 as i32));
        }
    }

    #[test]
    fn files_match_exact_paths_and_directories_include_descendants() {
        let dir = std::env::temp_dir().join(format!("locksmith-target-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("data.txt");
        let result = (|| {
            std::fs::write(&file, b"test")?;
            let file_target = Target::open(&file)?;
            let dir_target = Target::open(&dir)?;
            assert!(file_target.matches(&file_target.nt_path));
            assert!(!file_target.matches(file_target.nt_path.join("child")));
            assert!(dir_target.matches(&file_target.nt_path));
            assert!(dir_target.matches(&dir_target.nt_path));
            let sibling = format!("{}-sibling", dir_target.nt_path.display());
            assert!(!dir_target.matches(sibling));
            anyhow::Ok(())
        })();
        let cleanup_file = std::fs::remove_file(&file);
        let cleanup_dir = std::fs::remove_dir(&dir);
        result.unwrap();
        cleanup_file.unwrap();
        cleanup_dir.unwrap();
    }

    #[test]
    fn preserves_unpaired_utf16_in_paths_and_matching() {
        let name: Vec<_> = format!("locksmith-native-{}-", std::process::id())
            .encode_utf16()
            .chain([0xd800])
            .chain(".tmp".encode_utf16())
            .collect();
        let file = std::env::temp_dir().join(OsString::from_wide(&name));
        let result = (|| {
            let opened = std::fs::File::create(&file)?;
            let native = win32_path_to_nt_path(&file)?;
            let native_units: Vec<_> = native.as_os_str().encode_wide().collect();
            assert!(native_units.ends_with(&name));
            assert!(is_same_or_ancestor_of(&native, &native));
            let mut altered = native_units.clone();
            *altered.iter_mut().find(|unit| **unit == 0xd800).unwrap() = 0xfffd;
            assert!(!is_same_or_ancestor_of(
                &native,
                OsString::from_wide(&altered)
            ));
            drop(opened);
            anyhow::Ok(())
        })();
        let cleanup = std::fs::remove_file(&file);
        result.unwrap();
        cleanup.unwrap();
    }

    #[test]
    fn windows_unicode_case_and_component_boundaries() {
        assert!(is_same_or_ancestor_of(
            r"C:\Ärger\ДАННЫЕ",
            r"c:\ärger\данные\文件.txt"
        ));
        assert!(is_same_or_ancestor_of(r"C:\Ärger", r"C:\ärger"));
        assert!(!is_same_or_ancestor_of(r"C:\Ärger", r"C:\ärgerlich\file"));
    }

    #[test]
    fn unrelated_unicode_prefix_does_not_panic() {
        assert!(!is_same_or_ancestor_of(r"C:\a", r"C:\你好\b"));
        assert!(!is_same_or_ancestor_of(r"C:\ab", r"C:\😀\b"));
    }

    #[test]
    fn unicode_paths_match_at_valid_boundaries() {
        assert!(is_same_or_ancestor_of(r"C:\你好", r"C:\你好"));
        assert!(is_same_or_ancestor_of(r"C:\你好", r"C:\你好\b"));
        assert!(!is_same_or_ancestor_of(r"C:\你", r"C:\你好\b"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_exact_match() {
        assert!(is_same_or_ancestor_of(r"C:\Users", r"C:\Users"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_subject_is_child() {
        assert!(is_same_or_ancestor_of(r"C:\Users", r"C:\Users\TestUser"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_subject_is_grandchild() {
        assert!(is_same_or_ancestor_of(
            r"C:\Users",
            r"C:\Users\TestUser\file.txt"
        ));
    }

    #[test]
    fn test_is_same_or_ancestor_of_different_paths() {
        assert!(!is_same_or_ancestor_of(r"C:\Users", r"C:\Windows"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_partial_match_not_ancestor() {
        assert!(!is_same_or_ancestor_of(r"C:\Users", r"C:\User"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_reference_is_child_of_subject() {
        assert!(!is_same_or_ancestor_of(r"C:\Users\TestUser", r"C:\Users"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_empty_paths() {
        assert!(is_same_or_ancestor_of("", ""));
        assert!(!is_same_or_ancestor_of("a", ""));
        assert!(!is_same_or_ancestor_of("", "a"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_no_trailing_slash_on_reference() {
        assert!(is_same_or_ancestor_of(r"C:\Users", r"C:\Users\Test"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_subject_is_shorter_and_starts_with() {
        assert!(!is_same_or_ancestor_of(r"C:\Users\Project", r"C:\Users"));
    }

    #[test]
    fn test_is_same_or_ancestor_of_different_casing() {
        // On Windows, comparison should be case-insensitive.
        assert!(is_same_or_ancestor_of(r"C:\Users", r"C:\Users"));
        assert!(is_same_or_ancestor_of(r"C:\Users", r"C:\USERS\TestUser"));
        assert!(is_same_or_ancestor_of(r"C:\USERS\", r"C:\Users\TestUser"));
    }
    #[test]
    fn test_is_same_or_ancestor_of_reference_ends_with_slash() {
        // The function should correctly handle if reference_path ends with a slash,
        // though NT paths typically don't.

        assert!(is_same_or_ancestor_of(r"C:\Users\", r"C:\Users\TestUser"));
        assert!(is_same_or_ancestor_of(r"C:\Users\", r"C:\Users\"));
        assert!(!is_same_or_ancestor_of(
            r"C:\Users\",
            r"C:\Users" // Subject does not have trailing slash
        ));
    }

    #[test]
    fn test_is_same_or_ancestor_of_not_direct_child() {
        // Example: ref = "A\B", subject = "A\BC" (should be false)
        assert!(!is_same_or_ancestor_of(r"C:\Us", r"C:\Users"));
    }
}

#[cfg(test)]
mod kill_tests {
    use super::*;

    #[test]
    fn preparing_a_target_changes_host_lookup_and_access_policy_together() {
        let mut target = Target::open(std::env::current_exe().unwrap()).unwrap();
        let mode = target.scan_mode();
        assert_eq!(mode, ScanMode::ReadOnly);
        assert!(mode.includes_host());
        assert!(mode.allows_supplemental_lookup());
        assert!(!mode.requests_termination_access());

        target.prepare_for_termination().unwrap();
        let mode = target.scan_mode();
        assert_eq!(
            mode,
            ScanMode::ForTermination {
                file_id: file_id(target.handle()).unwrap()
            }
        );
        assert!(!mode.includes_host());
        assert!(!mode.allows_supplemental_lookup());
        assert!(mode.requests_termination_access());
    }

    #[test]
    fn verification_requires_two_prepared_targets_and_matching_paths_and_ids() {
        let path = std::env::current_exe().unwrap();
        let mut original = Target::open(&path).unwrap();
        let mut fresh = Target::open(&path).unwrap();
        assert!(original.verify_identity(&fresh).is_err());
        original.prepare_for_termination().unwrap();
        assert!(original.verify_identity(&fresh).is_err());
        assert!(fresh.verify_identity(&original).is_err());
        fresh.prepare_for_termination().unwrap();
        original.verify_identity(&fresh).unwrap();

        // Vary one piece of evidence at a time.
        fresh.nt_path = original.nt_path.with_file_name("different.exe");
        assert!(original.verify_identity(&fresh).is_err());
        fresh.nt_path = original.nt_path.clone();
        let mut other_id = file_id(original.handle()).unwrap();
        other_id.1[0] ^= 1;
        fresh.matcher.mode = ScanMode::ForTermination { file_id: other_id };
        assert!(original.verify_identity(&fresh).is_err());
    }

    #[test]
    fn destructive_match_requires_exact_case_and_file_identity() {
        let mut target = Target::open(std::env::current_exe().unwrap()).unwrap();
        let other = Target::open(std::env::temp_dir()).unwrap();
        target.prepare_for_termination().unwrap();
        assert!(target.matcher.accepts_handle(target.handle()).unwrap());
        assert!(!target.matcher.accepts_handle(other.handle()).unwrap());
        assert!(
            target
                .matcher
                .accepts_handle(windows::Win32::Foundation::HANDLE::default())
                .is_err()
        );
        let mut matcher = target.matcher;
        matcher.reference = "Report.txt".encode_utf16().collect();
        assert!(!matcher.matches("report.txt"));
        assert!(matcher.matches("Report.txt"));
        matcher.is_directory = true;
        assert!(matcher.accepts_handle(other.handle()).unwrap());
        assert!(!matcher.matches(r"report.txt\child"));
        assert!(matcher.matches(r"Report.txt\child"));
        assert!(!matcher.matches(r"Report.txt-old\child"));
    }
}
