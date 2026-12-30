//! Optional exact-object lookup after a stalled handle query. Class 47 is
//! reserved by Windows. Unsupported or ambiguous replies add no matches.
use crate::{
    handle_ext::handle_to_nt_path,
    path_ext::{Target, file_id},
    process_ext::Process,
};
use std::{
    collections::HashSet,
    os::windows::io::{BorrowedHandle, FromRawHandle, IntoRawHandle, OwnedHandle},
    path::Path,
    sync::mpsc,
    time::{Duration, Instant},
};
use windows::{
    Wdk::Storage::FileSystem::{FileProcessIdsUsingFileInformation, NtQueryInformationFile},
    Win32::{
        Foundation::{
            HANDLE, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
            STATUS_SUCCESS,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle, GetVolumeInformationByHandleW,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE},
        },
    },
    core::Owned,
};

/// Outcome of a read-only supplemental lookup. Only a full pool permits deferral.
pub enum Lookup {
    /// No worker slot was available. No native query ran.
    NoSlot,
    /// The worker missed its deadline and may still hold its slot.
    TimedOut,
    /// Verified matches, possibly empty if the query failed or was unsupported.
    Finished(Vec<Process>),
}

/// Validates the reply size and collects distinct PIDs above 4, excluding this process.
fn parse(words: &[usize], bytes: usize) -> Option<HashSet<u32>> {
    // ULONG count followed by a pointer-aligned ULONG_PTR array.
    let count = *words.first()? as u32 as usize;
    if bytes > std::mem::size_of_val(words) || count >= bytes / size_of::<usize>() {
        return None;
    }
    let mut ids = HashSet::new();
    for &word in &words[1..][..count] {
        let pid = u32::try_from(word).ok()?;
        if pid > 4 && pid != std::process::id() {
            ids.insert(pid);
        }
    }
    Some(ids)
}

/// Queries PIDs using the file, starting each attempt before the deadline.
/// An in-flight Windows call may still finish late.
fn query(handle: HANDLE, deadline: Instant) -> Option<HashSet<u32>> {
    let mut buf = vec![0usize; 128];
    while Instant::now() < deadline {
        let mut io = IO_STATUS_BLOCK::default();
        let bytes = std::mem::size_of_val(buf.as_slice());
        // SAFETY: Target::open creates a synchronous handle. This worker owns
        // the target for the full call, with aligned writable output and IOSB.
        let status = unsafe {
            NtQueryInformationFile(
                handle,
                &mut io,
                buf.as_mut_ptr().cast(),
                bytes as u32,
                FileProcessIdsUsingFileInformation,
            )
        };
        if status == STATUS_SUCCESS {
            return parse(&buf, io.Information);
        }
        if !matches!(
            status,
            STATUS_BUFFER_OVERFLOW | STATUS_BUFFER_TOO_SMALL | STATUS_INFO_LENGTH_MISMATCH
        ) || bytes >= 256 * 1024
        {
            return None;
        }
        buf.resize(buf.len() * 2, 0);
    }
    None
}

// Only a read-only consistency check. FAT directory slots can be reused,
// so never accept the index alone or use it to authorize termination.
/// Evidence used to recheck a read-only lookup. On FAT32 and exFAT the volume
/// and file index are checked alongside the path and never authorize termination.
#[derive(PartialEq)]
enum Identity {
    Full(crate::path_ext::FileId),
    Fat(u32, u32, u32),
}

/// Reads the file ID, falling back to the volume serial and file index on
/// FAT32 or exFAT if time remains.
fn identity(handle: HANDLE, deadline: Instant) -> Option<Identity> {
    if Instant::now() >= deadline {
        return None;
    }
    if let Ok(id) = file_id(handle) {
        return Some(Identity::Full(id));
    }
    if Instant::now() >= deadline {
        return None;
    }
    let mut fs = [0u16; 32];
    // SAFETY: the caller keeps the synchronous handle alive through both calls.
    unsafe { GetVolumeInformationByHandleW(handle, None, None, None, None, Some(&mut fs)) }.ok()?;
    let name = String::from_utf16(&fs[..fs.iter().position(|&v| v == 0)?]).ok()?;
    if !matches!(name.as_str(), "FAT32" | "exFAT") || Instant::now() >= deadline {
        return None;
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut info) }.ok()?;
    let (hi, lo) = (info.nFileIndexHigh, info.nFileIndexLow);
    (info.nNumberOfLinks == 1 && (hi, lo) != (0, 0) && (hi, lo) != (u32::MAX, u32::MAX))
        .then_some(Identity::Fat(info.dwVolumeSerialNumber, hi, lo))
}

/// Reopens the path and requires a single link, the same NT path and matching identity.
fn open_matching(path: &Path, id: &Identity, name: &Path, deadline: Instant) -> Option<Target> {
    let fresh = Target::open_until(path, Some(deadline)).ok()?;
    (fresh.single_link && fresh.nt_path == name && identity(fresh.handle(), deadline)? == *id)
        .then_some(fresh)
}

// Opening processes, validating liveness and re-opening the path all
// run under one deadline. Only owned handles cross the channel.
/// Limits how long the caller waits without cancelling a late worker.
/// Report slot exhaustion separately from terminal startup failures.
fn bounded(
    deadline: Instant,
    job: impl FnOnce() -> Option<Vec<(u32, OwnedHandle)>> + Send + 'static,
) -> Lookup {
    let (send, recv) = mpsc::channel();

    if let Err(error) = crate::workers::spawn_lookup(move || {
        let result = job();
        // Classify by completion time even if the receiver has not timed out yet.
        let _ = send.send(if Instant::now() < deadline {
            Reply::Completed(result)
        } else {
            Reply::Expired
        });
    }) {
        return match error.kind() {
            std::io::ErrorKind::WouldBlock => Lookup::NoSlot,
            _ => Lookup::Finished(Vec::new()),
        };
    }
    receive(&recv, deadline)
}

/// Lookup outcome classified by the worker before sending the reply.
enum Reply {
    /// The worker finished before the deadline. `None` means no usable result.
    Completed(Option<Vec<(u32, OwnedHandle)>>),
    /// The worker checked the clock at or after the deadline and discarded the result.
    Expired,
}

/// Waits for the remaining time and counts only a timeout or an expired reply as a stall.
fn receive(recv: &mpsc::Receiver<Reply>, deadline: Instant) -> Lookup {
    match recv.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Reply::Completed(Some(items))) => Lookup::Finished(
            items
                .into_iter()
                .map(|(pid, h)| Process::from_read_only(pid, h))
                .collect(),
        ),
        Ok(Reply::Expired) | Err(mpsc::RecvTimeoutError::Timeout) => Lookup::TimedOut,
        _ => Lookup::Finished(Vec::new()),
    }
}

/// Rejects batches over 1,024 PIDs and skips processes that cannot be opened
/// for read-only checks. Abandons the batch if time runs out before the next open.
fn open_candidates(first: HashSet<u32>, deadline: Instant) -> Option<Vec<(u32, OwnedHandle)>> {
    if first.is_empty() || first.len() > 1024 {
        return None;
    }
    let mut candidates = Vec::new();
    for pid in first {
        if Instant::now() >= deadline {
            return None;
        }
        // SAFETY: request query and synchronization only, never termination.
        if let Ok(h) = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        } {
            candidates.push((pid, unsafe { OwnedHandle::from_raw_handle(h.0) }));
        }
    }
    if candidates.is_empty() {
        return None;
    }
    Some(candidates)
}

/// Runs a read-only lookup with an independent target handle so the worker
/// can finish safely even if the caller stops waiting.
pub fn lookup(target: &Target, timeout: Duration) -> Lookup {
    // SAFETY: the target owns the source through duplication. Only the
    // independent duplicate crosses the worker boundary.
    let source_handle = unsafe { BorrowedHandle::borrow_raw(target.handle().0) };
    let Ok(duplicate) = source_handle.try_clone_to_owned() else {
        return Lookup::Finished(Vec::new());
    };
    let requested_path = target.requested_path.clone();
    let nt_path = target.nt_path.clone();
    let deadline = Instant::now() + timeout;
    bounded(deadline, move || {
        lookup_verified_holders(duplicate, &requested_path, &nt_path, deadline, query)
    })
}

/// Keeps live candidates seen on both the original file and a fresh open of
/// the requested path. An expired deadline or failed verification discards
/// the entire result.
fn lookup_verified_holders(
    duplicate: OwnedHandle,
    requested_path: &Path,
    nt_path: &Path,
    deadline: Instant,
    mut query_pids: impl FnMut(HANDLE, Instant) -> Option<HashSet<u32>>,
) -> Option<Vec<(u32, OwnedHandle)>> {
    if Instant::now() >= deadline {
        return None;
    }
    // SAFETY: transfer the independently owned duplicate exactly once.
    let original_handle = unsafe { Owned::new(HANDLE(duplicate.into_raw_handle())) };
    let file_identity = identity(*original_handle, deadline)?;
    let initial_pids = query_pids(*original_handle, deadline)?;
    let mut candidates = open_candidates(initial_pids, deadline)?;

    // A PID may have been reused before open_candidates acquired its handle.
    // Require the PID to still be a holder while we retain that process handle.
    let reopened_target = open_matching(requested_path, &file_identity, nt_path, deadline)?;
    let confirmed_pids = query_pids(reopened_target.handle(), deadline)?;

    // Reject renamed originals even if a replacement reused the FAT directory slot.
    if Instant::now() >= deadline || handle_to_nt_path(&original_handle).ok()? != nt_path {
        return None;
    }
    // Recheck the path after the second query and keep the file open during filtering.
    let _verified_target = open_matching(requested_path, &file_identity, nt_path, deadline)?;

    // Check the process handles retained across the second query, not freshly opened PIDs.
    candidates.retain(|(pid, process_handle)| {
        Instant::now() < deadline
            && confirmed_pids.contains(pid)
            && Process::is_running(process_handle)
    });
    (Instant::now() < deadline).then_some(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_lookup_never_queries_the_file() {
        let path = std::env::current_exe().unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(
            lookup_verified_holders(file.into(), &path, &path, Instant::now(), |_, _| {
                panic!("query started after deadline")
            })
            .is_none()
        );
    }

    #[test]
    fn lookup_requires_a_second_reply_and_keeps_only_confirmed_candidates() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target.txt");
        std::fs::write(&path, [])?;
        let target = Target::open(&path)?;
        assert!(target.single_link);
        // Simulate PID replies only. Use a real live process for the handle checks.
        let pid = std::process::id();
        let run = |second| {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut replies = [Some(HashSet::from([pid])), second].into_iter();
            let result = lookup_verified_holders(
                std::fs::File::open(&path).unwrap().into(),
                &path,
                &target.nt_path,
                deadline,
                |_, end| {
                    assert_eq!(end, deadline);
                    replies.next().unwrap()
                },
            );
            assert_eq!(replies.len(), 0);
            result
        };
        let confirmed = run(Some(HashSet::from([pid]))).unwrap();
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].0, pid);
        assert!(run(Some(HashSet::new())).unwrap().is_empty());
        assert!(run(None).is_none());
        drop(target);
        dir.close()?;
        Ok(())
    }

    #[test]
    fn new_hard_link_stops_lookup_before_the_second_query() -> anyhow::Result<()> {
        use windows::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target.txt");
        std::fs::write(&path, [])?;
        let target = Target::open(&path)?;
        assert!(target.single_link);
        // The initial target was eligible, but the fresh open must recheck the link count.
        if let Err(error) = std::fs::hard_link(&path, dir.path().join("alias.txt")) {
            let code = error.raw_os_error().map(|code| code as u32);
            if code == Some(ERROR_INVALID_FUNCTION.0) || code == Some(ERROR_NOT_SUPPORTED.0) {
                return Ok(()); // The temporary volume does not support hard links.
            }
            return Err(error.into());
        }
        assert!(!Target::open(&path)?.single_link);
        let mut calls = 0;
        let result = lookup_verified_holders(
            std::fs::File::open(&path)?.into(),
            &path,
            &target.nt_path,
            Instant::now() + Duration::from_secs(5),
            |_, _| {
                calls += 1;
                Some(HashSet::from([std::process::id()]))
            },
        );
        assert_eq!(calls, 1);
        assert!(result.is_none());
        drop(target);
        dir.close()?;
        Ok(())
    }

    #[test]
    fn detects_missing_or_replaced_target() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let original_path = dir.path().join("a");
        let renamed_path = dir.path().join("b");
        std::fs::write(&original_path, [])?;
        let mut original = Target::open(&original_path)?;
        let can_kill = original.prepare_for_termination().is_ok();
        let id = identity(original.handle(), Instant::now() + Duration::from_secs(3)).unwrap();
        assert_eq!(can_kill, matches!(id, Identity::Full(_)));
        let check = || {
            open_matching(
                &original_path,
                &id,
                &original.nt_path,
                Instant::now() + Duration::from_secs(3),
            )
            .is_some()
        };
        assert!(open_matching(&original_path, &id, &original.nt_path, Instant::now()).is_none());
        assert!(query(original.handle(), Instant::now()).is_none());
        assert!(check());
        assert_eq!(original.verify_path().is_ok(), can_kill);
        let mut calls = 0;
        let result = lookup_verified_holders(
            std::fs::File::open(&original_path)?.into(),
            &original_path,
            &original.nt_path,
            Instant::now() + Duration::from_secs(5),
            |_, _| {
                calls += 1;
                if calls == 2 {
                    std::fs::rename(&original_path, &renamed_path).unwrap();
                    std::fs::write(&original_path, []).unwrap();
                }
                Some(HashSet::from([std::process::id()]))
            },
        );
        assert_eq!(calls, 2);
        assert!(result.is_none());
        std::fs::remove_file(&original_path)?;
        assert!(!check());
        assert!(original.verify_path().is_err());
        std::fs::write(&original_path, [])?;
        assert!(!check());
        assert!(original.verify_path().is_err());
        drop(original);
        dir.close()?;
        Ok(())
    }
    #[test]
    fn rejects_truncation_and_impossible_counts() {
        let w = size_of::<usize>();
        assert!(parse(&[2, 55], 2 * w).is_none());
        assert!(parse(&[1, 55], 2 * w - 1).is_none());
        assert!(parse(&[0], 2 * w).is_none());
        assert!(parse(&[u32::MAX as usize], w).is_none());
    }
    #[test]
    fn filters_self_and_system_and_deduplicates() {
        let pid = std::process::id() as usize;
        let words = [5, 0, 4, pid, pid + 1, pid + 1];
        assert_eq!(
            parse(&words, size_of_val(&words)).unwrap(),
            HashSet::from([pid as u32 + 1])
        );
    }
}

#[cfg(test)]
/// Checks how lookup deadlines distinguish stalls from unavailable results.
mod deadline_tests {
    use super::*;
    #[test]
    fn worker_expiry_is_counted_even_when_reply_is_already_queued() {
        let (tx, rx) = mpsc::channel();
        tx.send(Reply::Expired).unwrap();
        assert!(matches!(
            receive(&rx, Instant::now() + Duration::from_secs(1)),
            Lookup::TimedOut
        ));
    }

    #[test]
    fn unavailable_lookup_and_stall_are_distinct() {
        let _guard = crate::workers::isolate_workers();
        let failed = bounded(Instant::now() + Duration::from_secs(5), || None);
        assert!(matches!(failed, Lookup::Finished(items) if items.is_empty()));
        let (resume, wait) = mpsc::channel::<()>();
        let blocked = bounded(Instant::now(), move || {
            let _ = wait.recv();
            None
        });
        assert!(matches!(blocked, Lookup::TimedOut));
        drop(resume);
    }
}
