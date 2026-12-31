//! Process-wide accounting of which state databases this process has open.
//!
//! Restore is an offline, exclusive operation: it must never write into a
//! database that a live [`StateStore`](super::store::StateStore) still owns.
//! Within one process that is provable, because every store registers its path
//! on open and unregisters it on drop.
//!
//! This is deliberately a *per-process* guarantee, not a host-wide one. Two
//! independent wg-basic processes are outside its reach, which is exactly why
//! restore also refuses to run unless the operator has stopped the management
//! service.

use std::{
    collections::HashMap,
    path::{Component, Path, PathBuf},
    sync::{Mutex, OnceLock},
};

fn open_databases() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static OPEN: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    OPEN.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Records that this process holds `path` open.
///
/// The count matters: a nested open of the same database must not let the inner
/// handle's drop erase the outer handle's registration.
pub(crate) fn register(path: &Path) {
    if let Ok(mut open) = open_databases().lock() {
        *open.entry(canonical_key(path)).or_insert(0) += 1;
    }
}

/// Records that this process no longer holds `path` open.
pub(crate) fn unregister(path: &Path) {
    #[cfg(test)]
    UNREGISTER_PROBE.with(|probe| {
        if let Some(probe) = probe.borrow_mut().as_mut() {
            probe(path);
        }
    });
    let key = canonical_key(path);
    if let Ok(mut open) = open_databases().lock() {
        if let Some(count) = open.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&key);
            }
        }
    }
}

#[cfg(test)]
type UnregisterProbe = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static UNREGISTER_PROBE: std::cell::RefCell<Option<UnregisterProbe>> =
        const { std::cell::RefCell::new(None) };
}

/// Installs a thread-local observer called as a store releases its path claim.
///
/// Tests use this to prove the SQLite connection is already closed at the
/// moment the in-process claim is released.
#[cfg(test)]
pub(crate) fn set_unregister_probe(probe: impl FnMut(&Path) + 'static) {
    UNREGISTER_PROBE.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(probe));
    });
}

#[cfg(test)]
pub(crate) fn clear_unregister_probe() {
    UNREGISTER_PROBE.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

/// Whether this process currently holds `path` open.
///
/// Compares canonical keys, so equivalent spellings (`/a/./b`, `/a/x/../b`,
/// or a symlinked parent) name the same database rather than looking unrelated.
pub(crate) fn is_open_in_this_process(path: &Path) -> bool {
    let key = canonical_key(path);
    open_databases()
        .lock()
        .map(|open| open.get(&key).is_some_and(|count| *count > 0))
        .unwrap_or(true)
}

/// Canonicalizes a database path where the filesystem allows it.
///
/// An existing file is resolved through symlinks and `..`; when the file does
/// not exist yet (or a symlinked component cannot be resolved), the deepest
/// existing ancestor is canonicalized and the remaining lexical segments are
/// normalized on top. This keeps open and restore checks consistent for paths
/// that are equivalent on disk.
fn canonical_key(path: &Path) -> PathBuf {
    // Resolve the path as the filesystem sees it before any lexical collapse:
    // in `link/../state.db`, `..` steps up from `link`'s target, not from the
    // spelling of the parent component.
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    if let Some(name) = path.file_name() {
        if let Some(parent) = path.parent() {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
                let candidate = canonical_parent.join(name);
                if let Ok(canonical) = std::fs::canonicalize(&candidate) {
                    return canonical;
                }
                return candidate;
            }
        }
    }
    normalize(path)
}

/// Lexical normalization removes `.` segments, collapses repeated separators,
/// and resolves `..` against preceding normal components.
fn normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.has_root() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_is_exclusive_per_path() {
        let path = Path::new("/tmp/wgb-registry-a.db");
        assert!(!is_open_in_this_process(path));
        register(path);
        assert!(is_open_in_this_process(path));
        // A different spelling of the same file is still the same database.
        assert!(is_open_in_this_process(Path::new(
            "/tmp/./wgb-registry-a.db"
        )));
        assert!(is_open_in_this_process(Path::new(
            "/tmp/wgb-registry-sub/../wgb-registry-a.db"
        )));
        unregister(path);
        assert!(!is_open_in_this_process(path));
    }

    #[test]
    fn nested_registration_survives_inner_unregister() {
        let path = Path::new("/tmp/wgb-registry-nested.db");
        register(path);
        register(path);
        unregister(path);
        assert!(
            is_open_in_this_process(path),
            "the outer handle still holds the database open"
        );
        unregister(path);
        assert!(!is_open_in_this_process(path));
    }

    #[test]
    fn normalization_collapses_cur_dir_and_repeated_separators() {
        assert_eq!(
            normalize(Path::new("/tmp//./state.db")),
            normalize(Path::new("/tmp/state.db"))
        );
    }

    #[test]
    fn normalization_resolves_parent_components() {
        assert_eq!(
            normalize(Path::new("/tmp/a/b/../state.db")),
            PathBuf::from("/tmp/a/state.db")
        );
    }

    #[cfg(unix)]
    #[test]
    fn registration_resolves_parent_components_after_symlinks() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-inuse-alias-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("elsewhere/inner")).unwrap();
        let database = root.join("elsewhere/state.db");
        std::fs::write(&database, b"placeholder").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(root.join("elsewhere/inner"), &link).unwrap();

        let alias = root.join("link/../state.db");
        register(&database);
        assert!(
            is_open_in_this_process(&alias),
            "link/../state.db resolves to elsewhere/state.db"
        );
        assert!(
            !is_open_in_this_process(&root.join("state.db")),
            "lexical collapse must not conflate the two databases"
        );
        unregister(&alias);
        assert!(!is_open_in_this_process(&database));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn registration_detects_symlink_and_parent_spellings() {
        let root = std::env::temp_dir().join(format!("wg-basic-inuse-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("real")).unwrap();
        let database = root.join("real/state.db");
        std::fs::write(&database, b"placeholder").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(root.join("real"), &link).unwrap();

        register(&database);
        assert!(is_open_in_this_process(&link.join("state.db")));
        assert!(is_open_in_this_process(&root.join("link/../real/state.db")));
        unregister(&link.join("state.db"));
        assert!(!is_open_in_this_process(&database));
        let _ = std::fs::remove_dir_all(root);
    }
}
