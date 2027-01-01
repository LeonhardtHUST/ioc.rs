//! Atomic first insert for stored plan records.
//!
//! This layer only publishes a **new** record under an authorized private root:
//!
//! * a reused record is classified without writing anything (`Reused`);
//! * a fresh insert is published with a complete-bytes temporary file and a
//!   same-directory **no-clobber** rename, so two writers can never both win;
//! * an expired record is not refreshed in this batch — refresh needs
//!   cross-process serialization or a real compare-and-swap and is reported as a
//!   typed [`PlanWriteError::Expired`] without touching the leaf;
//! * a different payload under the same address stays [`PlanRecordError::PayloadConflict`];
//! * corrupt records, future clocks and collisions are propagated, never folded
//!   into `Missing`, and no existing record is auto-quarantined or deleted.
//!
//! Windows x64 uses `MoveFileExW(.., .., 0)` (probed on fixed NTFS: it fails with
//! `ERROR_ALREADY_EXISTS` 183 / `ERROR_FILE_EXISTS` 80 instead of replacing and
//! preserves the destination bytes). Linux uses `renameat2(RENAME_NOREPLACE)`
//! (atomic no-replace since kernel 3.15). Any other platform returns an explicit
//! `Unsupported` publish error instead of silently degrading to copy/link.
//! Publication is not a crash-durability claim: there is no directory fsync on
//! Windows and a crash after the rename is outside this batch.

use crate::plan::{PlanId, PlanRecord, PlanRecordError, PutDecision, TimeContext, classify_put};
use crate::plan_store::{
    ExpiredPlan, MAX_PLAN_RECORD_BYTES, PlanReadError, PlanReadOutcome, PlanStoreRead,
};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

/// A temp-name collision is retried this many times before failing closed.
const MAX_TEMP_ATTEMPTS: u8 = 8;
static TEMP_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Write-path failures. Every unknown state is typed; none becomes `Missing`.
#[derive(Debug, Error)]
pub enum PlanWriteError {
    #[error(transparent)]
    Read(#[from] PlanReadError),
    #[error(transparent)]
    Record(#[from] PlanRecordError),
    #[error(
        "{0}; refresh requires cross-process serialization or a real CAS and is not \
         implemented in this batch"
    )]
    Expired(ExpiredPlan),
    #[error("candidate record is {size} bytes, above the {max}-byte plan record bound")]
    TooLarge { size: usize, max: u64 },
    #[error("temporary plan record {operation} failed at {path}: {source}")]
    Temp {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("temporary plan record cleanup failed at {path}: {source}")]
    TempCleanup {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("exclusive publish of {path} failed: {source}")]
    Publish {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "leaf vanished between the exclusive publish refusal and classification; \
         refusing to retry or to write a second record"
    )]
    ConcurrentRemoval,
}

/// Why a published record could not be confirmed by a fresh read.
#[derive(Debug)]
pub enum ConfirmationFailure {
    /// The leaf was not readable after a successful publish.
    Missing,
    /// Re-read failed (sharing, permissions, corruption, time).
    Read(PlanReadError),
    /// The record decoded but no longer matches the candidate.
    Record(PlanRecordError),
    /// The re-read record is already expired at the supplied time context.
    Expired { created_at: u64 },
    /// The re-read record exists but classifies as a fresh insert.
    UnexpectedState,
}

impl fmt::Display for ConfirmationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfirmationFailure::Missing => {
                write!(formatter, "record missing after publish")
            }
            ConfirmationFailure::Read(error) => write!(formatter, "confirmation read failed: {error}"),
            ConfirmationFailure::Record(error) => {
                write!(formatter, "confirmation record check failed: {error}")
            }
            ConfirmationFailure::Expired { created_at } => write!(
                formatter,
                "record is already expired at confirmation time (created_at={created_at})"
            ),
            ConfirmationFailure::UnexpectedState => {
                write!(formatter, "record exists but classifies as a new insert")
            }
        }
    }
}

/// Result of one write attempt.
#[derive(Debug)]
pub enum PlanWriteOutcome {
    /// The candidate was atomically published as a new leaf and confirmed.
    Inserted {
        created_at: u64,
        bytes_written: usize,
    },
    /// An identical, still-valid record already exists. Zero bytes were written
    /// to the leaf and no temporary file was created.
    Reused { created_at: u64 },
    /// The no-clobber publish succeeded but the confirming reread failed. This is
    /// a committed-but-unconfirmed state: it is never retried or rewritten here.
    CommittedUnconfirmed {
        created_at: u64,
        failure: ConfirmationFailure,
    },
}

impl PlanWriteOutcome {
    /// Record creation time the outcome refers to.
    pub fn created_at(&self) -> u64 {
        match self {
            PlanWriteOutcome::Inserted { created_at, .. }
            | PlanWriteOutcome::Reused { created_at }
            | PlanWriteOutcome::CommittedUnconfirmed { created_at, .. } => *created_at,
        }
    }

    /// `true` only for a confirmed first insert.
    pub fn is_inserted(&self) -> bool {
        matches!(self, PlanWriteOutcome::Inserted { .. })
    }
}

/// Write access to one authorized private plans root.
#[derive(Debug)]
pub struct PlanStoreWrite {
    root: PathBuf,
    reader: PlanStoreRead,
}

impl PlanStoreWrite {
    /// Caller authorizes this existing private plans root; roots are never
    /// derived or created here.
    pub fn check_explicit_root(root: &Path) -> Result<Self, PlanWriteError> {
        let reader = PlanStoreRead::check_explicit_root(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            reader,
        })
    }

    /// Authorized root this writer publishes into.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Publish `candidate` at `time`, reusing an identical valid record.
    ///
    /// The candidate must have been created at exactly `time.now` (see
    /// [`PlanRecord::new`]) and must be fresh at `time` (future timestamps and
    /// observation rollback are rejected). Expired records are never refreshed.
    pub fn put(
        &self,
        candidate: &PlanRecord,
        time: TimeContext,
    ) -> Result<PlanWriteOutcome, PlanWriteError> {
        candidate.freshness(time)?;
        if candidate.created_at() != time.now {
            return Err(PlanRecordError::CandidateTimeMismatch.into());
        }
        let bytes = candidate.encode()?;
        if bytes.len() as u64 > MAX_PLAN_RECORD_BYTES {
            return Err(PlanWriteError::TooLarge {
                size: bytes.len(),
                max: MAX_PLAN_RECORD_BYTES,
            });
        }
        let id = candidate.payload().id();
        match self.reader.get(id, time)? {
            PlanReadOutcome::Found(existing) => self.reuse_or_refuse(existing, candidate, time),
            PlanReadOutcome::Expired(expired) => Err(PlanWriteError::Expired(expired)),
            PlanReadOutcome::Missing => self.insert(candidate, id, &bytes, time),
        }
    }

    fn reuse_or_refuse(
        &self,
        existing: PlanRecord,
        candidate: &PlanRecord,
        time: TimeContext,
    ) -> Result<PlanWriteOutcome, PlanWriteError> {
        match classify_put(Some(&existing), candidate, time)? {
            PutDecision::ReuseExisting => Ok(PlanWriteOutcome::Reused {
                created_at: existing.created_at(),
            }),
            PutDecision::RefreshCandidate => Err(PlanWriteError::Expired(
                ExpiredPlan::from_created_at(existing.created_at()),
            )),
            // `classify_put` cannot return this with `Some(existing)`; treat a
            // contradictory answer as a hard failure rather than a success.
            PutDecision::InsertCandidate => Err(PlanWriteError::ConcurrentRemoval),
        }
    }

    fn insert(
        &self,
        candidate: &PlanRecord,
        id: &PlanId,
        bytes: &[u8],
        time: TimeContext,
    ) -> Result<PlanWriteOutcome, PlanWriteError> {
        let leaf = self.leaf(id);
        // Revalidate the root chain immediately before creating a temp inside it.
        PlanStoreRead::check_explicit_root(&self.root)?;
        let temp = self.create_temp(id, bytes)?;
        match crate::atomic::publish_no_clobber(&temp, &leaf) {
            Ok(()) => self.confirm(candidate, time, bytes.len()),
            Err(error) if already_exists(&error) => {
                self.remove_temp(&temp)?;
                self.classify_existing(candidate, time)
            }
            Err(source) => {
                self.remove_temp(&temp)?;
                Err(PlanWriteError::Publish { path: leaf, source })
            }
        }
    }

    fn classify_existing(
        &self,
        candidate: &PlanRecord,
        time: TimeContext,
    ) -> Result<PlanWriteOutcome, PlanWriteError> {
        match self.reader.get(candidate.payload().id(), time)? {
            PlanReadOutcome::Found(existing) => self.reuse_or_refuse(existing, candidate, time),
            PlanReadOutcome::Expired(expired) => Err(PlanWriteError::Expired(expired)),
            PlanReadOutcome::Missing => Err(PlanWriteError::ConcurrentRemoval),
        }
    }

    fn confirm(
        &self,
        candidate: &PlanRecord,
        time: TimeContext,
        bytes_written: usize,
    ) -> Result<PlanWriteOutcome, PlanWriteError> {
        let created_at = candidate.created_at();
        let failure = match self.reader.get(candidate.payload().id(), time) {
            Ok(PlanReadOutcome::Found(existing)) => {
                match classify_put(Some(&existing), candidate, time) {
                    Ok(PutDecision::ReuseExisting) => {
                        return Ok(PlanWriteOutcome::Inserted {
                            created_at,
                            bytes_written,
                        });
                    }
                    Ok(_) => ConfirmationFailure::UnexpectedState,
                    Err(error) => ConfirmationFailure::Record(error),
                }
            }
            Ok(PlanReadOutcome::Expired(expired)) => ConfirmationFailure::Expired {
                created_at: expired.created_at(),
            },
            Ok(PlanReadOutcome::Missing) => ConfirmationFailure::Missing,
            Err(error) => ConfirmationFailure::Read(error),
        };
        Ok(PlanWriteOutcome::CommittedUnconfirmed {
            created_at,
            failure,
        })
    }

    fn leaf(&self, id: &PlanId) -> PathBuf {
        self.root.join(format!("{}.json", id.as_str()))
    }

    fn create_temp(&self, id: &PlanId, bytes: &[u8]) -> Result<PathBuf, PlanWriteError> {
        let mut last_collision: Option<(PathBuf, io::Error)> = None;
        for _ in 0..MAX_TEMP_ATTEMPTS {
            let path = self.root.join(temp_name(id));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    let written = file
                        .write_all(bytes)
                        .and_then(|()| file.flush())
                        .and_then(|()| file.sync_all());
                    drop(file);
                    return match written {
                        Ok(()) => Ok(path),
                        Err(source) => self.fail_after_temp_write(path, source),
                    };
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    last_collision = Some((path, error));
                }
                Err(source) => {
                    return Err(PlanWriteError::Temp {
                        operation: "create",
                        path,
                        source,
                    });
                }
            }
        }
        let (path, source) = last_collision.expect("at least one temp attempt ran");
        Err(PlanWriteError::Temp {
            operation: "create",
            path,
            source,
        })
    }

    fn fail_after_temp_write(
        &self,
        path: PathBuf,
        source: io::Error,
    ) -> Result<PathBuf, PlanWriteError> {
        match fs::remove_file(&path) {
            Ok(()) => Err(PlanWriteError::Temp {
                operation: "write",
                path,
                source,
            }),
            Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => Err(PlanWriteError::Temp {
                operation: "write",
                path,
                source,
            }),
            Err(cleanup) => Err(PlanWriteError::TempCleanup {
                path,
                source: cleanup,
            }),
        }
    }

    fn remove_temp(&self, temp: &Path) -> Result<(), PlanWriteError> {
        match fs::remove_file(temp) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(PlanWriteError::TempCleanup {
                path: temp.to_path_buf(),
                source,
            }),
        }
    }
}

fn temp_name(id: &PlanId) -> String {
    let serial = TEMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!(
        ".plan-{}.{}.{}.{}.tmp",
        id.as_str(),
        std::process::id(),
        serial,
        nanos
    )
}

fn already_exists(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AlreadyExists
        || matches!(error.raw_os_error(), Some(80) | Some(183) | Some(17))
}
