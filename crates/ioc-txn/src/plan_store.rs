//! Read-only plan access for stable private directories, not hostile races.
//! Root authorization is a caller precondition; checks never grant permission.
use crate::plan::{Freshness, PlanId, PlanRecord, PlanRecordError, TimeContext};
use std::{
    fmt,
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};
use thiserror::Error;

/// Engineering read bound, not a workload guarantee. Future writers must agree.
pub const MAX_PLAN_RECORD_BYTES: u64 = 8 * 1024 * 1024;
#[derive(Debug, Error)]
pub enum PlanReadError {
    #[error("existing authorized absolute local root required")]
    InvalidRoot,
    #[error("configured root or ancestor is missing")]
    RootMissing,
    #[error("static link or reparse point rejected")]
    LinkOrReparse,
    #[error("root ancestor must be a directory")]
    NotDirectory,
    #[error("plan leaf must be a regular file")]
    NotRegularFile,
    #[error("record exceeds 8 MiB read bound")]
    TooLarge,
    #[error("{operation}: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("invalid stored record: {0}")]
    Corrupt(PlanRecordError),
    #[error("invalid record time: {0}")]
    Time(PlanRecordError),
}
#[derive(Debug)]
pub enum PlanReadOutcome {
    Missing,
    Expired(ExpiredPlan),
    Found(PlanRecord),
}
/// No record getter or conversion to a generally usable plan.
#[derive(Debug)]
pub struct ExpiredPlan {
    created_at: u64,
}
impl ExpiredPlan {
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    /// Crate-internal constructor for classification paths (read and write).
    pub(crate) fn from_created_at(created_at: u64) -> Self {
        Self { created_at }
    }
}
impl fmt::Display for ExpiredPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "plan expired (created_at={})", self.created_at)
    }
}
#[derive(Debug)]
pub struct PlanStoreRead {
    root: PathBuf,
}
impl PlanStoreRead {
    /// Caller has independently authorized this private plans root.
    /// Does not derive roots from CWD, IOC paths or request JSON. Does not create.
    pub fn check_explicit_root(root: &Path) -> Result<Self, PlanReadError> {
        check_root(root)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }
    pub fn get(&self, id: &PlanId, time: TimeContext) -> Result<PlanReadOutcome, PlanReadError> {
        check_root(&self.root)?;
        let leaf = self.root.join(format!("{}.json", id.as_str()));
        let meta = match fs::symlink_metadata(&leaf) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(PlanReadOutcome::Missing),
            Err(source) => {
                return Err(PlanReadError::Io {
                    operation: "leaf metadata",
                    source,
                });
            }
        };
        reject_link(&meta)?;
        if !meta.is_file() {
            return Err(PlanReadError::NotRegularFile);
        }
        // This is a read-only open, not create/write/append. Static checks are
        // not no-follow race protection; the private directory must be stable.
        let file = File::open(&leaf).map_err(|source| PlanReadError::Io {
            operation: "open record",
            source,
        })?;
        let opened = file.metadata().map_err(|source| PlanReadError::Io {
            operation: "handle metadata",
            source,
        })?;
        reject_link(&opened)?;
        if !opened.is_file() {
            return Err(PlanReadError::NotRegularFile);
        }
        if opened.len() > MAX_PLAN_RECORD_BYTES {
            return Err(PlanReadError::TooLarge);
        }
        let bytes = bounded_read(file)?;
        let record = PlanRecord::decode(id, &bytes).map_err(PlanReadError::Corrupt)?;
        match record.freshness(time).map_err(PlanReadError::Time)? {
            Freshness::Valid => Ok(PlanReadOutcome::Found(record)),
            Freshness::Expired => Ok(PlanReadOutcome::Expired(ExpiredPlan::from_created_at(
                record.created_at(),
            ))),
        }
    }
}
fn bounded_read(reader: impl Read) -> Result<Vec<u8>, PlanReadError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_PLAN_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| PlanReadError::Io {
            operation: "read record",
            source,
        })?;
    if bytes.len() as u64 > MAX_PLAN_RECORD_BYTES {
        return Err(PlanReadError::TooLarge);
    }
    Ok(bytes)
}
fn reject_link(meta: &Metadata) -> Result<(), PlanReadError> {
    if meta.file_type().is_symlink() {
        return Err(PlanReadError::LinkOrReparse);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(PlanReadError::LinkOrReparse);
        }
    }
    Ok(())
}
fn check_root(root: &Path) -> Result<(), PlanReadError> {
    if !root.is_absolute() || root.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PlanReadError::InvalidRoot);
    }
    #[cfg(windows)]
    {
        if !matches!(root.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
        {
            return Err(PlanReadError::InvalidRoot);
        }
    }
    let mut current = PathBuf::new();
    for part in root.components() {
        current.push(part.as_os_str());
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        let meta = fs::symlink_metadata(&current).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                PlanReadError::RootMissing
            } else {
                PlanReadError::Io {
                    operation: "root metadata",
                    source,
                }
            }
        })?;
        reject_link(&meta)?;
        if !meta.is_dir() {
            return Err(PlanReadError::NotDirectory);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_stream_limit_does_not_trust_length_metadata() {
        let bytes = bounded_read(io::repeat(b'x').take(MAX_PLAN_RECORD_BYTES)).unwrap();
        assert_eq!(bytes.len() as u64, MAX_PLAN_RECORD_BYTES);
        assert!(matches!(
            bounded_read(io::repeat(b'x')),
            Err(PlanReadError::TooLarge)
        ));
    }
}
