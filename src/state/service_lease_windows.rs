//! Windows service lease. `LockFileEx` is released when the handle closes,
//! including when the process dies. The DACL, not a mode bit, is the privacy check.

use super::super::privacy::{self, secret_file_owned_by_us};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
use wg_basic_win32_sys::{FileLock, LockError as WinLockError};

#[derive(Debug, thiserror::Error)]
pub enum LeaseError {
    #[error("the state service lease is already held")]
    Busy,
    #[error("the state service lease path is unsafe")]
    Unsafe,
    #[error("the state service lease could not be inspected or acquired")]
    Io,
}

pub struct ServiceLease {
    _file: FileLock,
    path: PathBuf,
}

pub struct MaintenanceLease {
    _file: FileLock,
}

impl MaintenanceLease {
    pub fn path_for_state(state: &Path) -> Result<PathBuf, LeaseError> {
        lock_path(state, ".maintenance.lock")
    }

    pub fn shared(state: &Path) -> Result<Self, LeaseError> {
        Ok(Self {
            _file: lock_file(&Self::path_for_state(state)?, false, false)?,
        })
    }

    pub fn exclusive(state: &Path) -> Result<Self, LeaseError> {
        Ok(Self {
            _file: lock_file(&Self::path_for_state(state)?, true, false)?,
        })
    }
}

impl ServiceLease {
    pub fn path_for_state(state: &Path) -> Result<PathBuf, LeaseError> {
        lock_path(state, ".serve.lock")
    }

    pub fn acquire(state: &Path) -> Result<Self, LeaseError> {
        let path = Self::path_for_state(state)?;
        let file = lock_file(&path, true, true)?;
        Ok(Self { _file: file, path })
    }

    pub fn is_held(state: &Path) -> Result<bool, LeaseError> {
        Self::is_held_by_uid(state, privacy::current_uid())
    }

    pub(crate) fn is_held_by_uid(state: &Path, _owner_uid: u32) -> Result<bool, LeaseError> {
        let path = Self::path_for_state(state)?;
        if !path.exists() {
            return Ok(false);
        }
        if !secret_file_owned_by_us(&path) {
            return Err(LeaseError::Unsafe);
        }
        match try_lock(&path, true, false) {
            Ok(lock) => {
                drop(lock);
                Ok(false)
            }
            Err(LeaseError::Busy) => Ok(true),
            Err(error) => Err(error),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn lock_path(state: &Path, suffix: &str) -> Result<PathBuf, LeaseError> {
    let absolute = std::path::absolute(state).map_err(|_| LeaseError::Io)?;
    let name = absolute.file_name().ok_or(LeaseError::Unsafe)?;
    let parent = absolute.parent().ok_or(LeaseError::Unsafe)?;
    let parent = fs::canonicalize(parent).map_err(|_| LeaseError::Io)?;
    let mut lock_name = name.to_os_string();
    lock_name.push(suffix);
    Ok(parent.join(lock_name))
}

fn lock_file(path: &Path, exclusive: bool, annotate: bool) -> Result<FileLock, LeaseError> {
    let parent = path.parent().ok_or(LeaseError::Unsafe)?;
    let parent_state =
        privacy::inspect(parent, privacy::current_uid()).map_err(|_| LeaseError::Unsafe)?;
    if !parent_state.is_dir || parent_state.mode & 0o022 != 0 {
        return Err(LeaseError::Unsafe);
    }
    try_lock(path, exclusive, annotate)
}

/// Opens the shared lease file, creating it privately when it is absent.
///
/// First use is racy by design: two processes may both find the path absent,
/// and the loser of `CreateFileW(CREATE_NEW)` sees AlreadyExists after the
/// winner created the file but possibly before it finished applying the
/// private DACL. A creator whose DACL step failed may also remove its
/// non-private file again. Poll briefly for a verified private file instead
/// of reporting a valid lease path as unsafe.
fn open_shared_lease_file(path: &Path) -> Result<std::fs::File, LeaseError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
    loop {
        match privacy::create_shared_secret_file(path) {
            Ok(file) => return Ok(file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if secret_file_owned_by_us(path) {
                    match OpenOptions::new().read(true).write(true).open(path) {
                        Ok(file) => return Ok(file),
                        Err(error) if error.raw_os_error() == Some(32) => {
                            // Another handle opened without share access denies
                            // the open itself; that is still a held lease, not
                            // an unsafe path.
                            return Err(LeaseError::Busy);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            // The creator rolled back a non-private file; try
                            // to create it again on the next iteration.
                        }
                        Err(_) => return Err(LeaseError::Unsafe),
                    }
                }
            }
            Err(error) if error.raw_os_error() == Some(32) => return Err(LeaseError::Busy),
            Err(_) => return Err(LeaseError::Unsafe),
        }
        if std::time::Instant::now() >= deadline {
            return Err(LeaseError::Unsafe);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn try_lock(path: &Path, exclusive: bool, annotate: bool) -> Result<FileLock, LeaseError> {
    let file = open_shared_lease_file(path)?;
    let locked = if exclusive {
        FileLock::try_exclusive(file)
    } else {
        FileLock::try_shared(file)
    };
    let lock = match locked {
        Ok(lock) => lock,
        Err(WinLockError::Busy) => return Err(LeaseError::Busy),
        Err(WinLockError::Io) => return Err(LeaseError::Io),
    };
    // Annotation happens only after the lock is ours: a contender must not
    // truncate or overwrite the holder's annotation before discovering Busy.
    if annotate {
        lock.file().set_len(0).map_err(|_| LeaseError::Io)?;
        let mut writer = lock.file();
        writeln!(
            writer,
            "pid={} started={}",
            std::process::id(),
            crate::state::now_seconds()
        )
        .map_err(|_| LeaseError::Io)?;
        writer.flush().map_err(|_| LeaseError::Io)?;
    }
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    fn scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-win-lease-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).expect("scratch directory");
        crate::state::privacy::restrict_directory(&root).expect("private scratch directory");
        root
    }

    #[test]
    fn lease_handles_are_shareable_and_nested_leases_obey_lock_modes() {
        let root = scratch("modes");
        let state = root.join("state.db");
        let first = ServiceLease::acquire(&state).expect("first shared-access lease");
        assert!(ServiceLease::is_held(&state).expect("probe can open the held lease"));
        assert!(matches!(
            ServiceLease::acquire(&state),
            Err(LeaseError::Busy)
        ));

        let shared_one =
            MaintenanceLease::shared(&state).expect("a shared maintenance lease nests");
        let shared_two =
            MaintenanceLease::shared(&state).expect("another shared maintenance lease nests");
        assert!(matches!(
            MaintenanceLease::exclusive(&state),
            Err(LeaseError::Busy)
        ));
        drop(shared_one);
        drop(shared_two);

        let exclusive =
            MaintenanceLease::exclusive(&state).expect("exclusive maintenance after shared drop");
        assert!(matches!(
            MaintenanceLease::shared(&state),
            Err(LeaseError::Busy)
        ));
        drop(exclusive);

        drop(first);
        assert!(!ServiceLease::is_held(&state).expect("released lease is not held"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn concurrent_first_creation_opens_the_same_lease() {
        let root = scratch("create-race");
        let state = root.join("state.db");
        let path = ServiceLease::path_for_state(&state).expect("lock path");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let barrier = std::sync::Arc::clone(&barrier);
                let path = path.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    open_shared_lease_file(&path).map(|_| ())
                })
            })
            .collect();
        for handle in handles {
            handle
                .join()
                .unwrap()
                .expect("a concurrent first creation is not reported as unsafe");
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_contender_does_not_overwrite_the_holders_annotation() {
        let root = scratch("annotation");
        let state = root.join("state.db");
        let first = ServiceLease::acquire(&state).expect("the first lease");
        let path = ServiceLease::path_for_state(&state).expect("lock path");
        let holder = first._file.file();

        let mut reader = holder;
        reader.seek(SeekFrom::Start(0)).unwrap();
        let mut annotation = String::new();
        reader.read_to_string(&mut annotation).unwrap();
        assert!(
            annotation.starts_with("pid="),
            "the holder wrote its annotation: {annotation:?}"
        );

        let mut writer = holder;
        writer.set_len(0).unwrap();
        writer.seek(SeekFrom::Start(0)).unwrap();
        writer.write_all(b"sentinel").unwrap();
        writer.flush().unwrap();

        assert!(matches!(
            ServiceLease::acquire(&state),
            Err(LeaseError::Busy)
        ));
        let mut reader = holder;
        reader.seek(SeekFrom::Start(0)).unwrap();
        let mut after = String::new();
        reader.read_to_string(&mut after).unwrap();
        assert_eq!(after, "sentinel", "contender truncated or rewrote the file");
        assert!(fs::metadata(&path).expect("lock file exists").is_file());
        drop(first);
        let _ = fs::remove_dir_all(root);
    }
}
