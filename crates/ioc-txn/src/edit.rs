//! Workspace-internal R5 commit of an already verified scalar edit.
//!
//! Not an apply/planner/runner or an authorization boundary. The caller must
//! have checked write authority and environment before taking the project lock.
//! Assumes cooperating peers and a private workdir. Recovery never replays an edit.

use crate::atomic::{AtomicError, atomic_replace, write_atomic_no_clobber};
use crate::backup::{
    ArtifactError, BACKUP_DIR_NAME, MAX_BACKUP_SCAN_BYTES, backup_id_of, backup_source,
    find_backup_by_id, workdir_for,
};
use crate::journal::{
    JournalChange, JournalError, JournalId, JournalRecord, STATUS_APPLIED, next_journal_id, utc_iso,
};
use crate::lock::{self, LockError, LockGuard};
use ioc_core::{IocFile, Parser, sha256::sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const PENDING_NAME: &str = "r5-edit.pending.json";
const RECORD_LIMIT: u64 = 128 * 1024;
const SCALAR_LIMIT: usize = 4096;

#[derive(Debug, Error)]
pub enum EditError {
    #[error("edit does not represent one changed scalar in a canonical .ioc")]
    InvalidEdit,
    #[error("transaction pending; reconcile the existing transaction before writing")]
    Pending,
    #[error("transaction evidence diverged: {0}; retain the files for inspection")]
    Diverged(&'static str),
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Artifact(#[from] ArtifactError),
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    Atomic(#[from] AtomicError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// A candidate already authorized by a higher layer. This checks its exact
/// byte-level scope: no new/deleted keys, reordering, or other changed values.
pub struct VerifiedEdit {
    before: Vec<u8>,
    after: Vec<u8>,
    changes: Vec<JournalChange>,
}

impl VerifiedEdit {
    pub fn new(before: Vec<u8>, after: Vec<u8>, key: &str) -> Result<Self, EditError> {
        Self::new_many(before, after, std::slice::from_ref(&key.to_owned()))
    }

    /// Same invariants as [`VerifiedEdit::new`], for a set of existing scalar
    /// keys applied in order. Every listed key must exist, change, and stay a
    /// scalar; no other key may differ.
    pub fn new_many(
        before: Vec<u8>,
        after: Vec<u8>,
        keys: &[String],
    ) -> Result<Self, EditError> {
        let changes = scalar_changes(&before, &after, keys)?;
        Ok(Self {
            before,
            after,
            changes,
        })
    }
}

fn scalar_changes(
    before: &[u8],
    after: &[u8],
    keys: &[String],
) -> Result<Vec<JournalChange>, EditError> {
    let parse = |bytes: &[u8]| {
        if bytes.len() as u64 > MAX_BACKUP_SCAN_BYTES {
            return Err(EditError::InvalidEdit);
        }
        let model = IocFile::parse(bytes, Parser::Strict).map_err(|_| EditError::InvalidEdit)?;
        (model.to_bytes() == bytes)
            .then_some(model)
            .ok_or(EditError::InvalidEdit)
    };
    let (mut old, new) = (parse(before)?, parse(after)?);
    if !old.entries.keys().eq(new.entries.keys()) {
        return Err(EditError::InvalidEdit);
    }
    if keys.is_empty() {
        return Err(EditError::InvalidEdit);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut changes = Vec::with_capacity(keys.len());
    for key in keys {
        if !seen.insert(key.as_str()) {
            return Err(EditError::InvalidEdit);
        }
        let (ip, param) = key.split_once('.').ok_or(EditError::InvalidEdit)?;
        let (Some(previous), Some(next)) = (old.entries.get(key), new.entries.get(key)) else {
            return Err(EditError::InvalidEdit);
        };
        if ip.is_empty()
            || param.is_empty()
            || key.len() > SCALAR_LIMIT
            || previous == next
            || previous.len().max(next.len()) > SCALAR_LIMIT
        {
            return Err(EditError::InvalidEdit);
        }
        changes.push(JournalChange {
            ip: ip.into(),
            param: param.into(),
            before: Value::String(previous.clone()),
            after: Value::String(next.clone()),
            status: STATUS_APPLIED.into(),
        });
        old.insert(key.to_owned(), next.clone());
    }
    // Round-trip alone admits preserved comments, BOM and line-ending changes.
    if old.to_bytes() != after {
        return Err(EditError::InvalidEdit);
    }
    Ok(changes)
}

fn missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

/// Read-only preflight. Every pending leaf blocks another edit, even if malformed.
/// A missing workdir is allowed; an existing nonordinary workdir is not.
pub fn pending_exists(workdir: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(workdir) {
        Ok(_) => lock::chain(workdir)?,
        Err(error) if missing(&error) => return Ok(false),
        Err(error) => return Err(error),
    }
    match fs::symlink_metadata(workdir.join(PENDING_NAME)) {
        Ok(_) => Ok(true),
        Err(error) if missing(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

fn read_leaf(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if missing(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let check = |metadata: &fs::Metadata| {
        lock::no_link(metadata)?;
        if !metadata.is_file() || metadata.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a bounded ordinary file",
            ));
        }
        Ok(())
    };
    check(&metadata)?;
    let file = File::open(path)?;
    check(&file.metadata()?)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeded read limit",
        ));
    }
    Ok(Some(bytes))
}

fn ensure_free(path: &Path) -> Result<(), EditError> {
    match path.symlink_metadata() {
        Ok(_) => Err(EditError::Diverged(
            "final journal name is already occupied",
        )),
        Err(error) if missing(&error) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn lower_sha(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    v: u32,
    before_sha256: String,
    after_sha256: String,
    journal: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingState {
    BeforeWithoutJournal,
    AfterNeedsJournal,
    AfterWithJournal,
}

/// Observation local to a locked settlement attempt, not a reusable write
/// permit. No caller can supply this state to `recover` or `commit`.
struct PendingAssessment {
    state: PendingState,
    raw: Vec<u8>,
    record: JournalRecord,
    before_sha256: String,
    backup: Vec<u8>,
    source: Vec<u8>,
    journal_path: PathBuf,
    expected_journal: Vec<u8>,
}

struct Scope<'a> {
    guard: &'a LockGuard,
    target: &'a Path,
    workdir: PathBuf,
    storage: PathBuf,
    path_text: String,
}

impl<'a> Scope<'a> {
    fn new(guard: &'a LockGuard, target: &'a Path) -> Result<Self, EditError> {
        let workdir = workdir_for(target)?;
        let name = target.to_str().ok_or(EditError::InvalidEdit)?;
        if !target
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("ioc"))
            || target
                .file_name()
                .and_then(|s| s.to_str())
                .is_none_or(|s| s.contains(':'))
        {
            return Err(EditError::InvalidEdit);
        }
        let result = Self {
            guard,
            target,
            storage: workdir.join(BACKUP_DIR_NAME),
            workdir,
            path_text: name.replace('\\', "/"),
        };
        result.owned()?;
        Ok(result)
    }
    fn owned(&self) -> Result<(), EditError> {
        Ok(self
            .guard
            .check_owner_for(self.target.parent().ok_or(EditError::InvalidEdit)?)?)
    }
    fn current(&self) -> Result<Vec<u8>, EditError> {
        read_leaf(self.target, MAX_BACKUP_SCAN_BYTES)?.ok_or(EditError::Diverged("target missing"))
    }
    fn marker(&self) -> PathBuf {
        self.workdir.join(PENDING_NAME)
    }
    fn backup(&self, record: &JournalRecord, expected: &str) -> Result<Vec<u8>, EditError> {
        lock::chain(&self.storage)?;
        let Some(path) = find_backup_by_id(&self.storage, &record.backup_id)? else {
            return Err(EditError::Diverged("backup missing"));
        };
        let bytes = read_leaf(&path, MAX_BACKUP_SCAN_BYTES)?
            .ok_or(EditError::Diverged("backup missing"))?;
        if sha256_hex(&bytes) != expected {
            return Err(EditError::Diverged("backup full SHA mismatch"));
        }
        Ok(bytes)
    }
    fn prepare(&self, bytes: &VerifiedEdit, now: u64) -> Result<(PathBuf, Vec<u8>), EditError> {
        self.owned()?;
        if pending_exists(&self.workdir)? {
            return Err(EditError::Pending);
        }
        if self.current()? != bytes.before {
            return Err(EditError::Diverged("source changed"));
        }
        // Existing journal/backup formats admit four-digit calendar years only.
        if now > 253_402_300_799 {
            return Err(EditError::InvalidEdit);
        }
        match fs::symlink_metadata(&self.storage) {
            Ok(_) => lock::chain(&self.storage)?,
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error.into()),
        }
        let before = sha256_hex(&bytes.before);
        let after = sha256_hex(&bytes.after);
        let record = JournalRecord {
            journal_id: next_journal_id(&self.storage, now)?,
            timestamp: utc_iso(now),
            in_path: self.path_text.clone(),
            out_path: self.path_text.clone(),
            backup_id: backup_id_of(&bytes.before),
            changes: bytes.changes.clone(),
        };
        let journal = record.to_json();
        JournalRecord::from_json(&journal)?;
        let final_leaf = self
            .storage
            .join(format!("{}.json", record.journal_id.as_str()));
        ensure_free(&final_leaf)?;
        let pending = serde_json::to_vec(&Pending {
            v: 1,
            before_sha256: before.clone(),
            after_sha256: after,
            journal,
        })?;
        if pending.len() as u64 > RECORD_LIMIT {
            return Err(EditError::InvalidEdit);
        }
        backup_source(self.target, &bytes.before, &before, &self.workdir, now)?;
        if self.backup(&record, &before)? != bytes.before {
            return Err(EditError::Diverged("backup bytes changed"));
        }
        self.owned()?;
        write_atomic_no_clobber(&self.marker(), &pending)?;
        Ok((final_leaf, pending))
    }
    /// Read and classify the present evidence without publishing, removing or
    /// replaying anything. The existing guard must already belong to this project.
    fn assess_pending(&self) -> Result<Option<PendingAssessment>, EditError> {
        self.owned()?;
        let Some(raw) = read_leaf(&self.marker(), RECORD_LIMIT)? else {
            return Ok(None);
        };
        let mut pending: Pending = serde_json::from_slice(&raw)?;
        let record = JournalRecord::from_json(&pending.journal)?;
        pending.journal = record.to_json();
        // The private marker is machine-written in one representation. This
        // rejects duplicate keys (even nested), array coercion and partial edits.
        if serde_json::to_vec(&pending)? != raw {
            return Err(EditError::Diverged("pending record is not canonical"));
        }
        if pending.v != 1
            || !lower_sha(&pending.before_sha256)
            || !lower_sha(&pending.after_sha256)
            || pending.before_sha256 == pending.after_sha256
            || record.in_path != self.path_text
            || record.out_path != self.path_text
            || record.backup_id != pending.before_sha256[..12]
            || !(1..=200).contains(&record.changes.len())
        {
            return Err(EditError::Diverged("invalid pending binding"));
        }
        let backup = self.backup(&record, &pending.before_sha256)?;
        let mut reconstructed =
            IocFile::parse(&backup, Parser::Strict).map_err(|_| EditError::InvalidEdit)?;
        let mut keys = Vec::with_capacity(record.changes.len());
        for change in &record.changes {
            let key = change.key();
            let value = change
                .after
                .as_str()
                .ok_or(EditError::Diverged("after value is not an IOC scalar"))?;
            reconstructed.insert(key.clone(), value.to_owned());
            keys.push(key);
        }
        let reconstructed = reconstructed.to_bytes();
        if sha256_hex(&reconstructed) != pending.after_sha256
            || scalar_changes(&backup, &reconstructed, &keys)? != record.changes
        {
            return Err(EditError::Diverged(
                "pending change does not match its before/after images",
            ));
        }
        let journal_path = self
            .storage
            .join(format!("{}.json", record.journal_id.as_str()));
        let expected_journal = record.encode()?;
        let existing = read_leaf(&journal_path, RECORD_LIMIT)?;
        let source = self.current()?;
        let digest = sha256_hex(&source);
        let state = if digest == pending.before_sha256 {
            if source != backup {
                return Err(EditError::Diverged("source before image mismatch"));
            }
            if existing.is_some() {
                return Err(EditError::Diverged(
                    "source is before but final journal exists",
                ));
            }
            PendingState::BeforeWithoutJournal
        } else if digest == pending.after_sha256 {
            if source != reconstructed {
                return Err(EditError::Diverged(
                    "journal change does not explain the exact after image",
                ));
            }
            match existing {
                Some(bytes) if bytes != expected_journal => {
                    return Err(EditError::Diverged("final journal conflict"));
                }
                Some(_) => PendingState::AfterWithJournal,
                None => PendingState::AfterNeedsJournal,
            }
        } else {
            return Err(EditError::Diverged("source is neither expected image"));
        };
        Ok(Some(PendingAssessment {
            state,
            raw,
            record,
            before_sha256: pending.before_sha256,
            backup,
            source,
            journal_path,
            expected_journal,
        }))
    }

    fn settle(&self, after_journal: impl FnOnce()) -> Result<Recovery, EditError> {
        self.settle_observed(|| {}, after_journal)
    }

    fn settle_observed(
        &self,
        before_publish: impl FnOnce(),
        after_journal: impl FnOnce(),
    ) -> Result<Recovery, EditError> {
        let Some(pending) = self.assess_pending()? else {
            return Ok(Recovery::NoPending);
        };
        if pending.state == PendingState::AfterNeedsJournal {
            before_publish();
            // Do not leave a final record for a snapshot that has already
            // changed. Creation remains no-clobber after this recheck.
            self.recheck_pending(&pending, None)?;
            write_atomic_no_clobber(&pending.journal_path, &pending.expected_journal)?;
        }
        let expected_at_cleanup = match pending.state {
            PendingState::BeforeWithoutJournal => None,
            PendingState::AfterNeedsJournal | PendingState::AfterWithJournal => {
                if read_leaf(&pending.journal_path, RECORD_LIMIT)?.as_deref()
                    != Some(pending.expected_journal.as_slice())
                {
                    return Err(EditError::Diverged("final journal readback mismatch"));
                }
                after_journal();
                Some(pending.expected_journal.as_slice())
            }
        };
        // A successful publication/readback earlier does not authorize dropping
        // the only recovery marker if the final artifacts no longer agree.
        self.recheck_pending(&pending, expected_at_cleanup)?;
        fs::remove_file(self.marker())?;
        Ok(match pending.state {
            PendingState::BeforeWithoutJournal => Recovery::BeforeUnchanged,
            PendingState::AfterNeedsJournal | PendingState::AfterWithJournal => {
                Recovery::JournalConfirmed(pending.record.journal_id)
            }
        })
    }

    fn recheck_pending(
        &self,
        pending: &PendingAssessment,
        expected_journal: Option<&[u8]>,
    ) -> Result<(), EditError> {
        self.owned()?;
        if read_leaf(&self.marker(), RECORD_LIMIT)?.as_deref() != Some(pending.raw.as_slice())
            || self.current()? != pending.source
        {
            return Err(EditError::Diverged(
                "pending record or target changed during settlement",
            ));
        }
        if self.backup(&pending.record, &pending.before_sha256)? != pending.backup {
            return Err(EditError::Diverged("backup changed during settlement"));
        }
        if read_leaf(&pending.journal_path, RECORD_LIMIT)?.as_deref() != expected_journal {
            return Err(EditError::Diverged("journal changed during settlement"));
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Recovery {
    NoPending,
    BeforeUnchanged,
    JournalConfirmed(JournalId),
}

/// Complete the already verified edit. After pending publication a failure
/// deliberately preserves evidence; reconcile it with `recover` before retrying.
/// This is process-interruption recovery, not a power-loss durability promise.
pub fn commit(
    guard: &LockGuard,
    target: &Path,
    edit: &VerifiedEdit,
    now: u64,
) -> Result<JournalId, EditError> {
    commit_observed(guard, target, edit, now, |_| {})
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitPoint {
    Prepared,
    Replaced,
    JournalConfirmed,
}

// Private synchronization points for native process-interruption QA. The
// production entry passes an empty observer and exports no pause mechanism.
fn commit_observed(
    guard: &LockGuard,
    target: &Path,
    edit: &VerifiedEdit,
    now: u64,
    mut observe: impl FnMut(CommitPoint),
) -> Result<JournalId, EditError> {
    let scope = Scope::new(guard, target)?;
    let (final_leaf, pending) = scope.prepare(edit, now)?;
    observe(CommitPoint::Prepared);
    scope.owned()?;
    lock::chain(&scope.storage)?;
    ensure_free(&final_leaf)?;
    if read_leaf(&scope.marker(), RECORD_LIMIT)?.as_deref() != Some(pending.as_slice())
        || scope.current()? != edit.before
    {
        return Err(EditError::Diverged(
            "source or pending marker changed before replace",
        ));
    }
    atomic_replace(target, &edit.after)?;
    observe(CommitPoint::Replaced);
    match scope.settle(|| observe(CommitPoint::JournalConfirmed))? {
        Recovery::JournalConfirmed(id) => Ok(id),
        _ => Err(EditError::Diverged("replace not confirmed")),
    }
}

/// Reconcile pending with the exact disk image, reserving the original final
/// journal id. Never overwrites the target or clobbers a different journal.
pub fn recover(guard: &LockGuard, target: &Path) -> Result<Recovery, EditError> {
    Scope::new(guard, target)?.settle(|| {})
}

#[cfg(test)]
mod tests;
