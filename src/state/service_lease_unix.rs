//! Cross-process advisory ownership of one state path.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
pub enum LeaseError {
    #[error("the state service lease is already held")]
    Busy,
    #[error("the state service lease path is unsafe")]
    Unsafe,
    #[error("the state service lease could not be inspected or acquired")]
    Io,
}

/// Owns an advisory lock until its file descriptor is closed, including on
/// process death. File contents are informational and never prove ownership.
pub struct ServiceLease {
    _file: nix::fcntl::Flock<File>,
    path: PathBuf,
}

/// Coordinates purge/restore with online backups without stopping serve.
/// Backups take a shared lease; replacement and purge take an exclusive one.
pub struct MaintenanceLease {
    _file: nix::fcntl::Flock<File>,
}

/// Resolves the lock path against the canonical parent directory.
///
/// The state database is opened through its canonical parent, so resolving the
/// lock's parent the same way makes a symlinked parent alias the same lock
/// rather than bypassing it. The final file name is preserved.
fn lock_path_for_state(state: &Path, suffix: &str) -> Result<PathBuf, LeaseError> {
    let absolute = std::path::absolute(state).map_err(|_| LeaseError::Io)?;
    let name = absolute.file_name().ok_or(LeaseError::Unsafe)?;
    let parent = absolute.parent().ok_or(LeaseError::Unsafe)?;
    let parent = fs::canonicalize(parent).map_err(|_| LeaseError::Io)?;
    let mut lock_name = name.to_os_string();
    lock_name.push(suffix);
    Ok(parent.join(lock_name))
}

impl MaintenanceLease {
    pub fn path_for_state(state: &Path) -> Result<PathBuf, LeaseError> {
        lock_path_for_state(state, ".maintenance.lock")
    }

    pub fn shared(state: &Path) -> Result<Self, LeaseError> {
        Self::lock(state, nix::fcntl::FlockArg::LockSharedNonblock)
    }

    pub fn exclusive(state: &Path) -> Result<Self, LeaseError> {
        Self::lock(state, nix::fcntl::FlockArg::LockExclusiveNonblock)
    }

    fn lock(state: &Path, mode: nix::fcntl::FlockArg) -> Result<Self, LeaseError> {
        let path = Self::path_for_state(state)?;
        let parent = path.parent().ok_or(LeaseError::Unsafe)?;
        let parent_meta = fs::symlink_metadata(parent).map_err(|_| LeaseError::Unsafe)?;
        if !parent_meta.is_dir()
            || parent_meta.uid() != nix::unistd::geteuid().as_raw()
            || parent_meta.mode() & 0o022 != 0
        {
            return Err(LeaseError::Unsafe);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| LeaseError::Unsafe)?;
        verify_file(&file)?;
        let file = nix::fcntl::Flock::lock(file, mode).map_err(|(_, error)| {
            if error == nix::errno::Errno::EWOULDBLOCK {
                LeaseError::Busy
            } else {
                LeaseError::Io
            }
        })?;
        verify_file(&file)?;
        Ok(Self { _file: file })
    }
}

impl ServiceLease {
    pub fn path_for_state(state: &Path) -> Result<PathBuf, LeaseError> {
        lock_path_for_state(state, ".serve.lock")
    }

    pub fn acquire(state: &Path) -> Result<Self, LeaseError> {
        let path = Self::path_for_state(state)?;
        let parent = path.parent().ok_or(LeaseError::Unsafe)?;
        let parent_meta = fs::symlink_metadata(parent).map_err(|_| LeaseError::Unsafe)?;
        if !parent_meta.is_dir()
            || parent_meta.uid() != nix::unistd::geteuid().as_raw()
            || parent_meta.mode() & 0o022 != 0
        {
            return Err(LeaseError::Unsafe);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&path)
            .map_err(|_| LeaseError::Unsafe)?;
        verify_file(&file)?;
        let file = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| {
                if error == nix::errno::Errno::EWOULDBLOCK {
                    LeaseError::Busy
                } else {
                    LeaseError::Io
                }
            })?;
        verify_file(&file)?;
        file.set_len(0).map_err(|_| LeaseError::Io)?;
        let mut writer = &*file;
        writeln!(
            writer,
            "pid={} started={}",
            std::process::id(),
            crate::state::now_seconds()
        )
        .map_err(|_| LeaseError::Io)?;
        writer.flush().map_err(|_| LeaseError::Io)?;
        Ok(Self { _file: file, path })
    }

    /// Returns whether a live process holds the lock. Missing and stale lock
    /// files are free; their contents are not consulted.
    pub fn is_held(state: &Path) -> Result<bool, LeaseError> {
        Self::is_held_by_uid(state, nix::unistd::geteuid().as_raw())
    }

    /// Returns whether `owner_uid` holds the lease. The root-owned updater
    /// uses this because the management service owns the lock file.
    pub(crate) fn is_held_by_uid(state: &Path, owner_uid: u32) -> Result<bool, LeaseError> {
        let path = Self::path_for_state(state)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(LeaseError::Io),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != owner_uid
            || metadata.mode() & 0o777 != 0o600
        {
            return Err(LeaseError::Unsafe);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| LeaseError::Unsafe)?;
        verify_file_for_uid(&file, owner_uid)?;
        match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
            Ok(_lock) => Ok(false),
            Err((_, error)) if error == nix::errno::Errno::EWOULDBLOCK => Ok(true),
            Err(_) => Err(LeaseError::Io),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn verify_file(file: &File) -> Result<(), LeaseError> {
    verify_file_for_uid(file, nix::unistd::geteuid().as_raw())
}

fn verify_file_for_uid(file: &File, owner_uid: u32) -> Result<(), LeaseError> {
    let metadata = file.metadata().map_err(|_| LeaseError::Io)?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o777 != 0o600 {
        return Err(LeaseError::Unsafe);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn lock_excludes_another_open_file_and_releases_on_drop() {
        let root = std::env::temp_dir().join(format!("wg-basic-lease-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.join("state.db");
        let first = ServiceLease::acquire(&state).unwrap();
        assert!(ServiceLease::is_held(&state).unwrap());
        assert!(ServiceLease::is_held_by_uid(&state, nix::unistd::geteuid().as_raw()).unwrap());
        assert!(matches!(
            ServiceLease::acquire(&state),
            Err(LeaseError::Busy)
        ));
        drop(first);
        assert!(!ServiceLease::is_held(&state).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn group_or_world_readable_lease_files_are_rejected() {
        let root = std::env::temp_dir().join(format!("wg-basic-lease-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.join("state.db");
        let lock = ServiceLease::path_for_state(&state).unwrap();
        fs::write(&lock, b"informational").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            ServiceLease::is_held(&state),
            Err(LeaseError::Unsafe)
        ));
        assert!(matches!(
            ServiceLease::acquire(&state),
            Err(LeaseError::Unsafe)
        ));
        fs::write(&lock, b"informational").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o604)).unwrap();
        assert!(matches!(
            ServiceLease::is_held(&state),
            Err(LeaseError::Unsafe)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_backups_exclude_exclusive_maintenance_but_not_each_other() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-maint-lease-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.join("state.db");
        let first = MaintenanceLease::shared(&state).unwrap();
        let second = MaintenanceLease::shared(&state).unwrap();
        assert!(matches!(
            MaintenanceLease::exclusive(&state),
            Err(LeaseError::Busy)
        ));
        drop(first);
        drop(second);
        let exclusive = MaintenanceLease::exclusive(&state).unwrap();
        assert!(matches!(
            MaintenanceLease::shared(&state),
            Err(LeaseError::Busy)
        ));
        drop(exclusive);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lock_resolves_a_symlinked_parent_to_the_same_canonical_lock() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("wg-basic-lease-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let real = root.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.join("link");
        symlink(&real, &link).unwrap();

        let linked_state = link.join("state.db");
        let direct_state = real.join("state.db");
        let maintenance = MaintenanceLease::shared(&linked_state).unwrap();
        let lease = ServiceLease::acquire(&linked_state).unwrap();
        assert_eq!(
            lease.path(),
            direct_state.with_file_name("state.db.serve.lock")
        );
        assert!(
            ServiceLease::is_held(&direct_state).unwrap(),
            "the canonical path must observe the lease acquired through a symlinked parent"
        );
        assert!(matches!(
            ServiceLease::acquire(&direct_state),
            Err(LeaseError::Busy)
        ));
        assert!(matches!(
            MaintenanceLease::exclusive(&direct_state),
            Err(LeaseError::Busy)
        ));
        drop(maintenance);
        drop(lease);
        assert!(!ServiceLease::is_held(&direct_state).unwrap());
        fs::remove_dir_all(root).unwrap();
    }
}
