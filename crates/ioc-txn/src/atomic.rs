//! Same-volume atomic publication primitives (R5 second half, T-R5-03).
//!
//! Two operations, each with exactly one implementation per platform and **no
//! copy/delete fallback**:
//!
//! * [`publish_no_clobber`] — publish a **new** leaf; an existing destination is
//!   refused by the filesystem itself. Windows `MoveFileExW(.., 0)`; Linux
//!   `renameat2(RENAME_NOREPLACE)`; any other platform returns `Unsupported`.
//!   The plan store's first insert uses this (moved here in batch 8 so the plan
//!   store and the journal share one no-clobber implementation).
//! * [`replace_existing`] — atomically replace an existing leaf (or create it if
//!   missing). Windows `MoveFileExW(.., MOVEFILE_REPLACE_EXISTING)`; Linux
//!   `rename(2)`; any other platform returns `Unsupported`.
//!
//! Semantics are measured, not assumed: `crates/ioc-txn/tests/atomic_probe.rs`
//! records the NTFS facts (2026-11-25, Windows x64):
//!
//! | probe | `MoveFileExW(REPLACE_EXISTING)` | `ReplaceFileW` |
//! |---|---|---|
//! | existing target | success, bytes replaced, **file id changes** | success, bytes replaced, **file id changes** |
//! | missing target | success, file created | fails with `2` (`ERROR_FILE_NOT_FOUND`), not created |
//! | target open without `FILE_SHARE_DELETE` | fails with `5` (`ERROR_ACCESS_DENIED`), bytes kept | fails with `32` (`ERROR_SHARING_VIOLATION`), bytes kept |
//! | read-only target | fails with `5`, bytes kept | fails with `5`, bytes kept |
//! | cross-volume | fails with `17` (`ERROR_NOT_SAME_DEVICE`), bytes kept | not applicable |
//!
//! Durability is limited to flushing the temporary file (`sync_all`) before the
//! rename. There is no directory fsync on Windows; a crash after the rename is
//! outside this batch and is registered in the doc's unproven list.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

/// Temporary-name collision is retried this many times before failing closed.
const MAX_TEMP_ATTEMPTS: u8 = 8;
static TEMP_SERIAL: AtomicU64 = AtomicU64::new(0);

/// A temp-file or publication failure. No variant is silently downgraded.
#[derive(Debug, Error)]
pub enum AtomicError {
    #[error("temporary file {operation} failed at {path}: {source}")]
    Temp {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cleaning up temporary file {path} failed: {source}")]
    TempCleanup {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("exclusive publish to {leaf} was refused because the leaf already exists")]
    AlreadyExists { leaf: PathBuf },
    #[error("atomic replace of {target} via {temp} failed: {source}")]
    Replace {
        temp: PathBuf,
        target: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("no-clobber publish to {leaf} failed: {source}")]
    Publish {
        leaf: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("atomic publication is validated only on Windows and Linux; refusing to fall back to copy or link")]
    Unsupported,
}

impl AtomicError {
    /// Underlying OS error, when the failure came from the filesystem.
    pub fn io_error(&self) -> Option<&io::Error> {
        match self {
            AtomicError::Temp { source, .. }
            | AtomicError::TempCleanup { source, .. }
            | AtomicError::Replace { source, .. }
            | AtomicError::Publish { source, .. } => Some(source),
            AtomicError::AlreadyExists { .. } | AtomicError::Unsupported => None,
        }
    }

    /// Raw OS error code (`io::Error::raw_os_error`), for the service's mapping.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.io_error().and_then(io::Error::raw_os_error)
    }

    /// `true` when the destination already existed and was left untouched.
    pub fn is_already_exists(&self) -> bool {
        match self {
            AtomicError::AlreadyExists { .. } => true,
            _ => self
                .io_error()
                .map(already_exists)
                .unwrap_or(false),
        }
    }
}

/// Windows "leaf already exists" error codes: 80 `ERROR_FILE_EXISTS`,
/// 183 `ERROR_ALREADY_EXISTS`; Linux `EEXIST` (17).
fn already_exists(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AlreadyExists
        || matches!(error.raw_os_error(), Some(80) | Some(183) | Some(17))
}

/// Builder for a unique, same-directory temporary name.
fn temp_path(parent: &Path, tag: &str) -> PathBuf {
    let serial = TEMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    parent.join(format!(
        ".{tag}.{}.{}.{}.tmp",
        std::process::id(),
        serial,
        nanos
    ))
}

/// Create a complete temporary file **in `target`'s own directory** and flush it.
///
/// Same directory guarantees the later rename stays on one volume; complete bytes
/// before the rename guarantee the leaf is either old or new, never partial.
pub fn write_temp_sibling(target: &Path, tag: &str, bytes: &[u8]) -> Result<PathBuf, AtomicError> {
    let parent = target.parent().ok_or_else(|| AtomicError::Temp {
        operation: "locate parent of",
        path: target.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "target has no parent directory"),
    })?;
    if !parent.is_dir() {
        return Err(AtomicError::Temp {
            operation: "locate parent of",
            path: target.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::NotFound,
                "target parent is not a directory",
            ),
        });
    }
    let mut last_collision: Option<(PathBuf, io::Error)> = None;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let path = temp_path(parent, tag);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let written = file
                    .write_all(bytes)
                    .and_then(|()| file.flush())
                    .and_then(|()| file.sync_all());
                drop(file);
                return match written {
                    Ok(()) => Ok(path),
                    Err(source) => {
                        let cleanup = fs::remove_file(&path);
                        match cleanup {
                            Ok(()) => Err(AtomicError::Temp {
                                operation: "write",
                                path,
                                source,
                            }),
                            Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => {
                                Err(AtomicError::Temp {
                                    operation: "write",
                                    path,
                                    source,
                                })
                            }
                            Err(cleanup) => Err(AtomicError::TempCleanup {
                                path,
                                source: cleanup,
                            }),
                        }
                    }
                };
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_collision = Some((path, error));
            }
            Err(source) => {
                return Err(AtomicError::Temp {
                    operation: "create",
                    path,
                    source,
                });
            }
        }
    }
    let (path, source) = last_collision.expect("at least one temp attempt ran");
    Err(AtomicError::Temp {
        operation: "create",
        path,
        source,
    })
}

fn remove_temp(temp: &Path) -> Result<(), AtomicError> {
    match fs::remove_file(temp) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(AtomicError::TempCleanup {
            path: temp.to_path_buf(),
            source,
        }),
    }
}

/// Publish a new leaf from an already complete temp file. Existing leaves are
/// refused by the filesystem (`AlreadyExists`); the temp is still on disk and the
/// caller decides whether to retry under another name or clean it up.
pub fn publish_no_clobber(temp: &Path, leaf: &Path) -> io::Result<()> {
    publish_no_clobber_impl(temp, leaf)
}

/// Atomically write `bytes` to `target`, which **must not exist**.
///
/// On `AlreadyExists` the temp file is removed and the typed
/// [`AtomicError::AlreadyExists`] is returned, so the caller can pick another
/// name without ever touching the existing leaf.
pub fn write_atomic_no_clobber(target: &Path, bytes: &[u8]) -> Result<(), AtomicError> {
    let temp = write_temp_sibling(target, "atomic", bytes)?;
    match publish_no_clobber(&temp, target) {
        Ok(()) => Ok(()),
        Err(error) if already_exists(&error) => {
            remove_temp(&temp)?;
            Err(AtomicError::AlreadyExists {
                leaf: target.to_path_buf(),
            })
        }
        Err(source) => {
            remove_temp(&temp)?;
            Err(AtomicError::Publish {
                leaf: target.to_path_buf(),
                source,
            })
        }
    }
}

/// Atomically replace `target` with a complete temp file (creating it if missing).
///
/// The temp file must be in `target`'s directory (same volume). On failure the
/// temp is removed and `target` is left untouched; on success `target` holds
/// exactly the temp's bytes and the temp name is gone.
pub fn replace_existing(temp: &Path, target: &Path) -> io::Result<()> {
    replace_existing_impl(temp, target)
}

/// Complete write + flush + atomic replace of `target`.
pub fn atomic_replace(target: &Path, bytes: &[u8]) -> Result<(), AtomicError> {
    let temp = write_temp_sibling(target, "atomic-replace", bytes)?;
    match replace_existing(&temp, target) {
        Ok(()) => Ok(()),
        Err(source) => {
            let cleanup = remove_temp(&temp);
            match cleanup {
                Ok(()) => Err(AtomicError::Replace {
                    temp,
                    target: target.to_path_buf(),
                    source,
                }),
                Err(cleanup_error) => Err(cleanup_error),
            }
        }
    }
}

// --------------------------------------------------------------------------- Windows

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn publish_no_clobber_impl(temp: &Path, leaf: &Path) -> io::Result<()> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let from = wide(temp);
    let to = wide(leaf);
    // SAFETY: both pointers are NUL-terminated UTF-16 paths; flags 0 = no replace,
    // so an existing destination is refused by the filesystem instead of replaced.
    let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn replace_existing_impl(temp: &Path, target: &Path) -> io::Result<()> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    let from = wide(temp);
    let to = wide(target);
    // SAFETY: both pointers are NUL-terminated UTF-16 paths; REPLACE_EXISTING is a
    // single atomic rename that replaces the destination (and creates it if
    // missing). No COPY_ALLOWED: a cross-volume call fails instead of copy+delete.
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// --------------------------------------------------------------------------- Linux

#[cfg(all(not(windows), target_os = "linux"))]
fn publish_no_clobber_impl(temp: &Path, leaf: &Path) -> io::Result<()> {
    use core::ffi::{c_int, c_long, c_uint};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    #[cfg(target_arch = "x86_64")]
    const SYS_RENAMEAT2: c_long = 316;
    #[cfg(target_arch = "aarch64")]
    const SYS_RENAMEAT2: c_long = 382;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("renameat2 syscall number is not defined for this architecture");

    const AT_FDCWD: c_int = -100;
    const RENAME_NOREPLACE: c_uint = 1;

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }

    let from = CString::new(temp.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "temporary path contains NUL"))?;
    let to = CString::new(leaf.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "leaf path contains NUL"))?;
    // SAFETY: both pointers are NUL-terminated path bytes; RENAME_NOREPLACE refuses
    // an existing destination and never replaces it.
    let result = unsafe {
        syscall(
            SYS_RENAMEAT2,
            AT_FDCWD,
            from.as_ptr(),
            AT_FDCWD,
            to.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(not(windows), target_os = "linux"))]
fn replace_existing_impl(temp: &Path, target: &Path) -> io::Result<()> {
    // POSIX rename(2) is a single atomic directory operation: the destination is
    // replaced (or created) and never observed half-written. Different volumes
    // fail with EXDEV instead of degrading to copy+delete.
    fs::rename(temp, target)
}

// --------------------------------------------------------------------------- other

#[cfg(all(not(windows), not(target_os = "linux")))]
fn publish_no_clobber_impl(_temp: &Path, _leaf: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no-clobber publish is validated only on Windows (MoveFileExW) and Linux (renameat2); \
         refusing to fall back to copy or link",
    ))
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn replace_existing_impl(_temp: &Path, _target: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic replace is validated only on Windows (MoveFileExW) and Linux (rename); \
         refusing to fall back to copy+delete",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "iocrs-atomic-{tag}-{}-{serial}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp root");
        root
    }

    #[test]
    fn no_clobber_refuses_an_existing_leaf_and_keeps_its_bytes() {
        let root = temp_root("no-clobber");
        let leaf = root.join("record.json");
        fs::write(&leaf, b"original").unwrap();
        let error = write_atomic_no_clobber(&leaf, b"replacement").expect_err("must refuse");
        assert!(error.is_already_exists(), "{error:?}");
        assert_eq!(fs::read(&leaf).unwrap(), b"original");
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            1,
            "no temp file may survive a refused publish"
        );
        // A missing leaf is created atomically.
        let fresh = root.join("fresh.json");
        write_atomic_no_clobber(&fresh, b"new").expect("create fresh leaf");
        assert_eq!(fs::read(&fresh).unwrap(), b"new");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_replace_swaps_bytes_and_leaves_no_temp() {
        let root = temp_root("replace");
        let target = root.join("a.ioc");
        fs::write(&target, b"old-bytes").unwrap();
        atomic_replace(&target, b"restored-bytes").expect("atomic replace");
        assert_eq!(fs::read(&target).unwrap(), b"restored-bytes");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        // Creating a missing target also works (rename semantics).
        let missing = root.join("b.ioc");
        atomic_replace(&missing, b"created").expect("create via replace");
        assert_eq!(fs::read(&missing).unwrap(), b"created");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_replace_refuses_a_directory_target_and_keeps_the_temp_clean() {
        let root = temp_root("dir-target");
        let target = root.join("dir");
        fs::create_dir_all(&target).unwrap();
        let error = atomic_replace(&target, b"bytes").expect_err("directory target must fail");
        assert!(error.io_error().is_some(), "{error:?}");
        assert!(target.is_dir());
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            1,
            "the temp file must be cleaned up on failure"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
