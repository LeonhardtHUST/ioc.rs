//! Runtime apply-journal primitives (R5 second half, T-R5-03).
//!
//! ```text
//! journal_id  j-<UTC YYYYMMDD>-<sequence, at least 4 digits>
//! timestamp   UTC ISO-8601, e.g. 2026-11-25T12:00:00Z
//! in_path     original .ioc path (POSIX form)
//! out_path    resulting .ioc path (POSIX form)
//! backup_id   sha256(backup bytes)[..12]
//! changes[]   exactly { ip, param, before, after, status }
//! ```
//!
//! `status` belongs to **each** `changes[]` entry (never the top level) and its
//! only value is `applied`. A record with a different field set, a malformed
//! journal id or timestamp, or a status outside the closed set is **rejected**;
//! nothing is repaired or guessed.
//!
//! Storage is the same private directory as the backups (`<workdir>/.iocbak/`,
//! contract §7.3 "journal and backups share one domain"): journal records are
//! `<journal_id>.json`, backups are `<UTC>-<seq>-<stem>.ioc`, so the two never
//! collide and `prune()` (later batch) can clear both in one call.
//!
//! Ids are monotonic per UTC day and never reused: the next sequence is
//! max(existing valid same-day id) + 1, and if *any* file already uses the
//! candidate name (any suffix) the sequence advances instead of overwriting.
//! Writes publish through the same-directory **no-clobber** primitive
//! ([`crate::atomic::write_atomic_no_clobber`]); a write failure leaves no partial
//! record and no half-named id, and the caller still owns the failure decision.
//!
//! Reading is side-effect free and validates everything: a record that fails
//! validation is reported with its reason (never silently skipped, never folded
//! into "missing").

use crate::atomic::{AtomicError, write_atomic_no_clobber};
use crate::backup::{BACKUP_DIR_NAME, ArtifactError, find_backup_by_id, utc_stamp};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Journal records live next to backups (contract §7.3).
pub const JOURNAL_DIR_NAME: &str = BACKUP_DIR_NAME;
/// Journal file suffix (`<journal_id>.json`).
pub const JOURNAL_SUFFIX: &str = "json";
/// The only `changes[].status` value in this batch (closed set, contract §7.2).
pub const STATUS_APPLIED: &str = "applied";
/// Exact top-level field set (six fields, contract §7.2).
pub const JOURNAL_FIELDS: [&str; 6] = [
    "journal_id",
    "timestamp",
    "in_path",
    "out_path",
    "backup_id",
    "changes",
];
/// Exact per-change field set (five fields, contract §7.2).
pub const CHANGE_FIELDS: [&str; 5] = ["ip", "param", "before", "after", "status"];
/// Journal-id collision retries before failing closed.
const MAX_ID_ATTEMPTS: u8 = 8;

/// Journal failures. Every malformed state is typed; none becomes "missing".
#[derive(Debug, Error)]
pub enum JournalError {
    #[error("journal record is not an object")]
    NotAnObject,
    #[error("journal field set must be exactly {JOURNAL_FIELDS:?}, got {observed:?}")]
    FieldSet { observed: Vec<String> },
    #[error("journal change {index} field set must be exactly {CHANGE_FIELDS:?}, got {observed:?}")]
    ChangeFieldSet { index: usize, observed: Vec<String> },
    #[error("journal change {index}: {detail}")]
    Change { index: usize, detail: String },
    #[error("journal field {field}: {detail}")]
    Field { field: &'static str, detail: String },
    #[error("invalid journal_id {raw:?}: expected `j-<UTC YYYYMMDD>-<4+ digits>`")]
    InvalidId { raw: String },
    #[error("invalid journal timestamp {raw:?}: expected UTC `YYYY-MM-DDTHH:MM:SS[.fff]Z`")]
    InvalidTimestamp { raw: String },
    #[error("backup_id {raw:?} must be 12 lowercase hex characters (sha256 prefix)")]
    InvalidBackupId { raw: String },
    #[error("journal {id} does not exist under {storage}")]
    NotFound { id: String, storage: PathBuf },
    #[error("journal {id} is not valid JSON: {message}")]
    InvalidJson { id: String, message: String },
    #[error("journal {id} record is invalid: {source}")]
    Invalid {
        id: String,
        #[source]
        source: Box<JournalError>,
    },
    #[error("journal directory {path} is not a plain absolute directory: {message}")]
    Storage { path: PathBuf, message: String },
    #[error("journal I/O failed at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Atomic(#[from] AtomicError),
    #[error(transparent)]
    Backup(#[from] ArtifactError),
}

/// A validated `journal_id`: `j-<UTC YYYYMMDD>-<4+ digits>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JournalId(String);

impl JournalId {
    /// Parse and validate; never normalises or repairs.
    pub fn parse(raw: &str) -> Result<JournalId, JournalError> {
        let bytes = raw.as_bytes();
        let valid = bytes.len() >= 13
            && bytes.starts_with(b"j-")
            && bytes[2..10].iter().all(u8::is_ascii_digit)
            && bytes[10] == b'-'
            && bytes[11..].len() >= 4
            && bytes[11..].iter().all(u8::is_ascii_digit);
        if valid {
            Ok(JournalId(raw.to_string()))
        } else {
            Err(JournalError::InvalidId {
                raw: raw.to_string(),
            })
        }
    }

    pub fn from_parts(date_yyyymmdd: &str, sequence: u32) -> JournalId {
        JournalId(format!("j-{date_yyyymmdd}-{sequence:04}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for JournalId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One `changes[]` entry. Fields are exactly the contract's five; `status` is a
/// closed set (`applied` only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalChange {
    pub ip: String,
    pub param: String,
    pub before: Value,
    pub after: Value,
    pub status: String,
}

impl JournalChange {
    /// The semantic `.ioc` key this change refers to (`<ip>.<param>`).
    pub fn key(&self) -> String {
        format!("{}.{}", self.ip, self.param)
    }

    fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("after".to_string(), self.after.clone());
        map.insert("before".to_string(), self.before.clone());
        map.insert("ip".to_string(), Value::String(self.ip.clone()));
        map.insert("param".to_string(), Value::String(self.param.clone()));
        map.insert("status".to_string(), Value::String(self.status.clone()));
        Value::Object(map)
    }
}

/// A validated journal record (exactly the six contract fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub journal_id: JournalId,
    pub timestamp: String,
    pub in_path: String,
    pub out_path: String,
    pub backup_id: String,
    pub changes: Vec<JournalChange>,
}

impl JournalRecord {
    /// Validate an already-decoded record; the field set must be exact.
    pub fn from_json(value: &Value) -> Result<JournalRecord, JournalError> {
        let object = value.as_object().ok_or(JournalError::NotAnObject)?;
        let observed: Vec<String> = object.keys().cloned().collect();
        if observed.len() != JOURNAL_FIELDS.len()
            || !JOURNAL_FIELDS.iter().all(|field| object.contains_key(*field))
        {
            return Err(JournalError::FieldSet { observed });
        }
        let journal_id = JournalId::parse(field_str(object, "journal_id")?)?;
        let timestamp = field_str(object, "timestamp")?.to_string();
        if !is_utc_timestamp(&timestamp) {
            return Err(JournalError::InvalidTimestamp { raw: timestamp });
        }
        let in_path = non_empty(object, "in_path")?;
        let out_path = non_empty(object, "out_path")?;
        let backup_id = non_empty(object, "backup_id")?;
        if !is_backup_id(&backup_id) {
            return Err(JournalError::InvalidBackupId { raw: backup_id });
        }
        let raw_changes = object
            .get("changes")
            .and_then(Value::as_array)
            .ok_or_else(|| JournalError::Change {
                index: 0,
                detail: "changes must be an array".to_string(),
            })?;
        let mut changes = Vec::with_capacity(raw_changes.len());
        for (index, item) in raw_changes.iter().enumerate() {
            changes.push(parse_change(index, item)?);
        }
        Ok(JournalRecord {
            journal_id,
            timestamp,
            in_path,
            out_path,
            backup_id,
            changes,
        })
    }

    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            "backup_id".to_string(),
            Value::String(self.backup_id.clone()),
        );
        map.insert(
            "changes".to_string(),
            Value::Array(self.changes.iter().map(JournalChange::to_json).collect()),
        );
        map.insert("in_path".to_string(), Value::String(self.in_path.clone()));
        map.insert(
            "journal_id".to_string(),
            Value::String(self.journal_id.as_str().to_string()),
        );
        map.insert(
            "out_path".to_string(),
            Value::String(self.out_path.clone()),
        );
        map.insert(
            "timestamp".to_string(),
            Value::String(self.timestamp.clone()),
        );
        Value::Object(map)
    }

    /// Pretty JSON bytes (2-space indent, UTF-8, no ASCII escaping).
    pub fn encode(&self) -> Result<Vec<u8>, JournalError> {
        serde_json::to_vec_pretty(&self.to_json()).map_err(|error| JournalError::InvalidJson {
            id: self.journal_id.as_str().to_string(),
            message: error.to_string(),
        })
    }

    /// `<ip>.<param>` for every change (the rollback divergence allow-set).
    pub fn keys(&self) -> BTreeSet<String> {
        self.changes.iter().map(JournalChange::key).collect()
    }
}

fn field_str<'a>(
    object: &'a Map<String, Value>,
    key: &'static str,
) -> Result<&'a str, JournalError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| JournalError::Field {
            field: key,
            detail: "must be a string".to_string(),
        })
}

fn non_empty(object: &Map<String, Value>, key: &'static str) -> Result<String, JournalError> {
    let value = field_str(object, key)?.to_string();
    if value.is_empty() {
        return Err(JournalError::Field {
            field: key,
            detail: "must not be empty".to_string(),
        });
    }
    Ok(value)
}

fn parse_change(index: usize, value: &Value) -> Result<JournalChange, JournalError> {
    let object = value.as_object().ok_or_else(|| JournalError::Change {
        index,
        detail: "change must be an object".to_string(),
    })?;
    let observed: Vec<String> = object.keys().cloned().collect();
    if observed.len() != CHANGE_FIELDS.len()
        || !CHANGE_FIELDS.iter().all(|field| object.contains_key(*field))
    {
        return Err(JournalError::ChangeFieldSet { index, observed });
    }
    let ip = object["ip"].as_str().unwrap_or_default().to_string();
    let param = object["param"].as_str().unwrap_or_default().to_string();
    if ip.is_empty() || param.is_empty() {
        return Err(JournalError::Change {
            index,
            detail: "ip and param must be non-empty strings".to_string(),
        });
    }
    let status = object["status"].as_str().unwrap_or_default().to_string();
    if status != STATUS_APPLIED {
        return Err(JournalError::Change {
            index,
            detail: format!(
                "status={status:?} is outside the closed set [{STATUS_APPLIED:?}]"
            ),
        });
    }
    Ok(JournalChange {
        ip,
        param,
        before: object["before"].clone(),
        after: object["after"].clone(),
        status,
    })
}

fn is_backup_id(raw: &str) -> bool {
    raw.len() == 12
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn is_utc_timestamp(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 || !raw.ends_with('Z') {
        return false;
    }
    let fixed = &bytes[..19];
    let fixed_ok = fixed[..4].iter().all(u8::is_ascii_digit)
        && fixed[4] == b'-'
        && fixed[5..7].iter().all(u8::is_ascii_digit)
        && fixed[7] == b'-'
        && fixed[8..10].iter().all(u8::is_ascii_digit)
        && fixed[10] == b'T'
        && fixed[11..13].iter().all(u8::is_ascii_digit)
        && fixed[13] == b':'
        && fixed[14..16].iter().all(u8::is_ascii_digit)
        && fixed[16] == b':'
        && fixed[17..19].iter().all(u8::is_ascii_digit);
    if !fixed_ok {
        return false;
    }
    let tail = &bytes[19..bytes.len() - 1];
    if tail.is_empty() {
        return true;
    }
    tail[0] == b'.' && tail.len() > 1 && tail[1..].iter().all(u8::is_ascii_digit)
}

/// UTC date (`YYYYMMDD`) for a Unix second count.
pub fn utc_date(secs: u64) -> String {
    utc_stamp(secs)[..8].to_string()
}

/// UTC ISO-8601 second precision (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn utc_iso(secs: u64) -> String {
    let stamp = utc_stamp(secs);
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &stamp[0..4],
        &stamp[4..6],
        &stamp[6..8],
        &stamp[9..11],
        &stamp[11..13],
        &stamp[13..15]
    )
}

/// Next free id for the UTC day of `now`; **does not create the directory**.
///
pub fn next_journal_id(storage: &Path, now: u64) -> Result<JournalId, JournalError> {
    let date = utc_date(now);
    let prefix = format!("j-{date}-");
    let mut max_seq = 0u32;
    let names = storage_names(storage)?;
    for name in &names {
        let stem = name.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(name);
        if !stem.starts_with(&prefix) {
            continue;
        }
        if JournalId::parse(stem).is_err() {
            continue;
        }
        if let Ok(seq) = stem[prefix.len()..].parse::<u32>() {
            max_seq = max_seq.max(seq);
        }
    }
    let exhausted = || JournalError::Storage {
        path: storage.to_path_buf(),
        message: "daily journal sequence exhausted".to_string(),
    };
    let mut seq = max_seq.checked_add(1).ok_or_else(exhausted)?;
    loop {
        let candidate = JournalId::from_parts(&date, seq);
        let taken = names
            .iter()
            .any(|name| name == &format!("{}{JOURNAL_SUFFIX}", candidate.as_str()).as_str()
                || name.starts_with(&format!("{}.", candidate.as_str())));
        if !taken {
            return Ok(candidate);
        }
        seq = seq.checked_add(1).ok_or_else(exhausted)?;
    }
}

fn storage_names(storage: &Path) -> Result<Vec<String>, JournalError> {
    if !storage.exists() {
        return Ok(Vec::new());
    }
    if !storage.is_dir() {
        return Err(JournalError::Storage {
            path: storage.to_path_buf(),
            message: "not a directory".to_string(),
        });
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(storage).map_err(|error| JournalError::Io {
        path: storage.to_path_buf(),
        source: error,
    })? {
        let entry = entry.map_err(|error| JournalError::Io {
            path: storage.to_path_buf(),
            source: error,
        })?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

/// Result of a journal write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalWrite {
    pub id: JournalId,
    pub path: PathBuf,
}

/// Normalise, validate and atomically publish a journal record.
///
pub fn write_journal(storage: &Path, entry: &Value, now: u64) -> Result<JournalWrite, JournalError> {
    let object = entry.as_object().ok_or(JournalError::NotAnObject)?;
    for key in object.keys() {
        if !JOURNAL_FIELDS.contains(&key.as_str()) {
            return Err(JournalError::FieldSet {
                observed: object.keys().cloned().collect(),
            });
        }
    }
    crate::backup::ensure_directory(storage)?;
    let in_path = non_empty(object, "in_path")?;
    let out_path = non_empty(object, "out_path")?;
    let backup_id = non_empty(object, "backup_id")?;
    if !is_backup_id(&backup_id) {
        return Err(JournalError::InvalidBackupId { raw: backup_id });
    }
    let raw_changes = object
        .get("changes")
        .and_then(Value::as_array)
        .ok_or_else(|| JournalError::Change {
            index: 0,
            detail: "changes must be an array".to_string(),
        })?;
    let mut changes = Vec::with_capacity(raw_changes.len());
    for (index, item) in raw_changes.iter().enumerate() {
        let mut value = item.clone();
        let change = value.as_object_mut().ok_or_else(|| JournalError::Change {
            index,
            detail: "change must be an object".to_string(),
        })?;
        change
            .entry("status")
            .or_insert_with(|| Value::String(STATUS_APPLIED.to_string()));
        changes.push(parse_change(index, &value)?);
    }
    let timestamp = utc_iso(now);
    for _ in 0..MAX_ID_ATTEMPTS {
        let id = next_journal_id(storage, now)?;
        let record = JournalRecord {
            journal_id: id.clone(),
            timestamp: timestamp.clone(),
            in_path: in_path.clone(),
            out_path: out_path.clone(),
            backup_id: backup_id.clone(),
            changes: changes.clone(),
        };
        let bytes = record.encode()?;
        let path = storage.join(format!("{}.{JOURNAL_SUFFIX}", id.as_str()));
        match write_atomic_no_clobber(&path, &bytes) {
            Ok(()) => return Ok(JournalWrite { id, path }),
            Err(error) if error.is_already_exists() => continue,
            Err(error) => return Err(JournalError::Atomic(error)),
        }
    }
    Err(JournalError::Io {
        path: storage.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "journal ids kept colliding",
        ),
    })
}

/// Read and validate one journal record; side-effect free.
pub fn read_journal(storage: &Path, id: &JournalId) -> Result<JournalRecord, JournalError> {
    let path = storage.join(format!("{}.{JOURNAL_SUFFIX}", id.as_str()));
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(JournalError::NotFound {
                id: id.as_str().to_string(),
                storage: storage.to_path_buf(),
            });
        }
        Err(source) => return Err(JournalError::Io { path, source }),
    };
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| JournalError::InvalidJson {
        id: id.as_str().to_string(),
        message: error.to_string(),
    })?;
    let record = JournalRecord::from_json(&value).map_err(|error| JournalError::Invalid {
        id: id.as_str().to_string(),
        source: Box::new(error),
    })?;
    if record.journal_id != *id {
        return Err(JournalError::Invalid {
            id: id.as_str().to_string(),
            source: Box::new(JournalError::InvalidId {
                raw: record.journal_id.as_str().to_string(),
            }),
        });
    }
    Ok(record)
}

/// One journal candidate that did not pass the trust boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedJournal {
    pub file: String,
    pub reason: String,
}

/// Trustworthy journals plus the explicit reasons for every excluded candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalScan {
    /// Trustworthy records (for [`scan_journals_for`]: only the target's records).
    pub records: Vec<JournalRecord>,
    /// Candidates that failed the trust gates, with a reason each.
    pub skipped: Vec<SkippedJournal>,
    /// Trustworthy records bound to a *different* `.ioc` (ignored for this target).
    pub other_targets: Vec<String>,
}

impl JournalScan {
    /// Union of `<ip>.<param>` over all trustworthy records.
    pub fn allowed_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for record in &self.records {
            keys.extend(record.keys());
        }
        keys
    }

    /// One observable note per excluded record (never silently swallowed).
    pub fn skipped_note(&self) -> Option<String> {
        if self.skipped.is_empty() {
            return None;
        }
        let detail = self
            .skipped
            .iter()
            .map(|skip| format!("{}: {}", skip.file, skip.reason))
            .collect::<Vec<_>>()
            .join("; ");
        Some(format!(
            "{} 条 journal 未通过 §7.2 校验或未关联真实备份，已排除：{detail}",
            self.skipped.len()
        ))
    }
}

/// Scan `<storage>/*.json` and keep only records that pass both trust gates:
///
/// 1. the file stem is a valid `journal_id` and the record validates against the
///    six/five-field contract with `status=applied` (and matches its own id);
/// 2. the record's `backup_id` resolves to a real `.ioc` backup under the same
///    storage directory (content addressed, `sha256[..12]`).
///
/// Everything else is reported in [`JournalScan::skipped`] with a reason.
pub fn scan_journals(storage: &Path) -> Result<JournalScan, JournalError> {
    let mut scan = JournalScan::default();
    if !storage.exists() {
        return Ok(scan);
    }
    if !storage.is_dir() {
        return Err(JournalError::Storage {
            path: storage.to_path_buf(),
            message: "not a directory".to_string(),
        });
    }
    let mut files: Vec<PathBuf> = fs::read_dir(storage)
        .map_err(|error| JournalError::Io {
            path: storage.to_path_buf(),
            source: error,
        })?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some(JOURNAL_SUFFIX))
        .collect();
    files.sort();
    for path in files {
        let file = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let id = match JournalId::parse(&stem) {
            Ok(id) => id,
            Err(error) => {
                scan.skipped.push(SkippedJournal {
                    file,
                    reason: format!("文件名不满足 journal_id 形态（{error}）"),
                });
                continue;
            }
        };
        let record = match read_journal(storage, &id) {
            Ok(record) => record,
            Err(error) => {
                scan.skipped.push(SkippedJournal {
                    file,
                    reason: format!("txn.get() 拒绝（{error}）"),
                });
                continue;
            }
        };
        match find_backup_by_id(storage, &record.backup_id) {
            Ok(Some(_)) => scan.records.push(record),
            Ok(None) => scan.skipped.push(SkippedJournal {
                file,
                reason: format!(
                    "backup_id={:?} 未关联真实备份",
                    record.backup_id
                ),
            }),
            Err(error) => scan.skipped.push(SkippedJournal {
                file,
                reason: format!("backup_id 反查失败（{error}）"),
            }),
        }
    }
    Ok(scan)
}

/// Path comparison used to bind a journal to a target (documented rule):
/// separators are normalised to `/`, and the comparison is case-insensitive on
/// Windows (the filesystem is) but case-sensitive elsewhere. No other
/// normalisation is invented (no long-path prefix rewriting, no `..`, no symlink
/// resolution).
pub fn same_in_path(left: &str, right: &str) -> bool {
    let left = left.replace('\\', "/");
    let right = right.replace('\\', "/");
    if cfg!(windows) {
        left.eq_ignore_ascii_case(&right)
    } else {
        left == right
    }
}

/// Trustworthy journals **bound to `target_in_path`**.
///
/// This is the authorisation view used by `rollback_ioc`: a record whose
/// `in_path` names another `.ioc` must not authorise changes to this one, even
/// when both files share one project `.iocmcp/`. Records for other targets are
/// reported in [`JournalScan::other_targets`] (observable, not silently merged),
/// while records that fail the trust gates stay in [`JournalScan::skipped`].
pub fn scan_journals_for(storage: &Path, target_in_path: &str) -> Result<JournalScan, JournalError> {
    let mut scan = scan_journals(storage)?;
    let mut records = Vec::new();
    for record in std::mem::take(&mut scan.records) {
        if same_in_path(&record.in_path, target_in_path) {
            records.push(record);
        } else {
            scan.other_targets.push(record.journal_id.as_str().to_string());
        }
    }
    scan.records = records;
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{backup_id_of, backup_source, now_secs};
    use serde_json::json;
    use std::sync::atomic::AtomicU64;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = now_secs();
        let root = std::env::temp_dir().join(format!(
            "iocrs-journal-{tag}-{}-{serial}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp root");
        root
    }

    fn backup_for(root: &Path, bytes: &[u8]) -> (PathBuf, String) {
        let source = root.join("a.ioc");
        fs::write(&source, bytes).unwrap();
        let sha = ioc_core::sha256::sha256_hex(bytes);
        let workdir = root.join(crate::backup::WORKDIR_NAME);
        let backup = backup_source(&source, bytes, &sha, &workdir, 1_767_225_600).unwrap();
        let id = backup_id_of(&fs::read(&backup.path).unwrap());
        (workdir.join(JOURNAL_DIR_NAME), id)
    }

    fn change(ip: &str, param: &str) -> Value {
        json!({ "ip": ip, "param": param, "before": "0", "after": "1" })
    }

    #[test]
    fn journal_id_shape_and_sequence_are_oracle_compatible() {
        assert!(JournalId::parse("j-20261105-0001").is_ok());
        assert!(JournalId::parse("j-20261105-00001").is_ok());
        for bad in [
            "",
            "j-2026110-0001",
            "j-20261105-001",
            "j_20261105-0001",
            "20261105-0001",
            "j-20261105-0001.json",
            "j-20261305-0001x",
        ] {
            assert!(JournalId::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        assert_eq!(JournalId::from_parts("20261105", 1).as_str(), "j-20261105-0001");
        assert_eq!(
            JournalId::from_parts("20261105", 10_000).as_str(),
            "j-20261105-10000"
        );
        assert_eq!(utc_date(1_767_225_600), "20260101");
        assert_eq!(utc_iso(1_767_225_600), "2026-01-01T00:00:00Z");
        assert!(is_utc_timestamp("2026-01-01T00:00:00Z"));
        assert!(is_utc_timestamp("2026-01-01T00:00:00.123456Z"));
        assert!(!is_utc_timestamp("2026-01-01T00:00:00+00:00"));
        assert!(!is_utc_timestamp("2026-01-01 00:00:00Z"));
    }

    #[test]
    fn write_fills_ids_and_status_then_read_validates() {
        let root = temp_root("write");
        let (storage, backup_id) = backup_for(&root, b"#h\r\nMcu.Name=X\r\n");
        let write = write_journal(
            &storage,
            &json!({
                "in_path": "C:/proj/a.ioc",
                "out_path": "C:/proj/a.ioc",
                "backup_id": backup_id,
                "changes": [change("ADC1", "Resolution")],
            }),
            1_767_225_600,
        )
        .expect("write journal");
        assert_eq!(write.id.as_str(), "j-20260101-0001");
        let record = read_journal(&storage, &write.id).expect("read journal");
        assert_eq!(record.timestamp, "2026-01-01T00:00:00Z");
        assert_eq!(record.changes.len(), 1);
        assert_eq!(record.changes[0].status, STATUS_APPLIED);
        assert_eq!(
            record.keys().into_iter().collect::<Vec<_>>(),
            vec!["ADC1.Resolution".to_string()]
        );
        // Second write takes the next sequence and never overwrites the first.
        let second = write_journal(
            &storage,
            &json!({
                "in_path": "C:/proj/a.ioc",
                "out_path": "C:/proj/a.ioc",
                "backup_id": backup_id,
                "changes": [change("ADC1", "Resolution")],
            }),
            1_767_225_600,
        )
        .expect("write second journal");
        assert_eq!(second.id.as_str(), "j-20260101-0002");
        assert!(read_journal(&storage, &write.id).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_for_target_keeps_only_matching_in_path_records() {
        let root = temp_root("scan-for");
        let (storage, backup_id_a) = backup_for(&root, b"#h\r\nMcu.Name=A\r\n");
        let b_ioc = root.join("b.ioc");
        fs::write(&b_ioc, b"#h\r\nMcu.Name=B\r\n").unwrap();
        let b_bytes = fs::read(&b_ioc).unwrap();
        let b_sha = ioc_core::sha256::sha256_hex(&b_bytes);
        let workdir = root.join(crate::backup::WORKDIR_NAME);
        let backup_b = backup_source(&b_ioc, &b_bytes, &b_sha, &workdir, 1_767_225_600).unwrap();
        let backup_id_b = crate::backup::backup_id_of(&fs::read(&backup_b.path).unwrap());
        write_journal(
            &storage,
            &json!({
                "in_path": "C:\\proj\\a.ioc", "out_path": "C:\\proj\\a.ioc",
                "backup_id": backup_id_a,
                "changes": [change("Mcu", "Name")],
            }),
            1_767_225_600,
        )
        .unwrap();
        write_journal(
            &storage,
            &json!({
                "in_path": "C:/proj/b.ioc", "out_path": "C:/proj/b.ioc",
                "backup_id": backup_id_b,
                "changes": [change("Mcu", "IPNb")],
            }),
            1_767_225_600,
        )
        .unwrap();
        // A target using `/` matches a record written with `\` (separator normalisation).
        let scan = scan_journals_for(&storage, "C:/proj/a.ioc").unwrap();
        assert_eq!(scan.records.len(), 1, "{:?}", scan.other_targets);
        assert_eq!(scan.records[0].backup_id, backup_id_a);
        assert_eq!(scan.other_targets.len(), 1);
        assert_eq!(
            scan.allowed_keys().into_iter().collect::<Vec<_>>(),
            vec!["Mcu.Name".to_string()]
        );
        let backslash = scan_journals_for(&storage, "C:\\proj\\a.ioc").unwrap();
        assert_eq!(backslash.records.len(), 1);
        // Another target sees only its own record.
        let other = scan_journals_for(&storage, "C:/proj/b.ioc").unwrap();
        assert_eq!(other.records.len(), 1);
        assert_eq!(
            other.allowed_keys().into_iter().collect::<Vec<_>>(),
            vec!["Mcu.IPNb".to_string()]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_records_are_rejected_not_repaired() {
        let root = temp_root("reject");
        let (storage, backup_id) = backup_for(&root, b"#h\r\nMcu.Name=X\r\n");
        let valid = json!({
            "in_path": "a.ioc",
            "out_path": "a.ioc",
            "backup_id": backup_id,
            "changes": [change("ADC1", "Resolution")],
        });
        // Extra top-level field.
        let mut extra = valid.clone();
        extra["extra"] = json!(1);
        assert!(matches!(
            write_journal(&storage, &extra, 1_767_225_600),
            Err(JournalError::FieldSet { .. })
        ));
        // status outside the closed set.
        let mut bad_status = valid.clone();
        bad_status["changes"][0]["status"] = json!("pending");
        assert!(matches!(
            write_journal(&storage, &bad_status, 1_767_225_600),
            Err(JournalError::Change { .. })
        ));
        // Missing param / short backup id.
        let mut bad_change = valid.clone();
        bad_change["changes"][0]["status"] = json!("applied");
        bad_change["changes"][0]["param"] = json!("");
        assert!(matches!(
            write_journal(&storage, &bad_change, 1_767_225_600),
            Err(JournalError::Change { .. })
        ));
        let mut bad_backup = valid.clone();
        bad_backup["backup_id"] = json!("abc");
        assert!(matches!(
            write_journal(&storage, &bad_backup, 1_767_225_600),
            Err(JournalError::InvalidBackupId { .. })
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_reports_missing_and_corrupt_records_distinctly() {
        let root = temp_root("read");
        let (storage, backup_id) = backup_for(&root, b"#h\r\nMcu.Name=X\r\n");
        let write = write_journal(
            &storage,
            &json!({
                "in_path": "a.ioc", "out_path": "a.ioc",
                "backup_id": backup_id,
                "changes": [change("ADC1", "Resolution")],
            }),
            1_767_225_600,
        )
        .unwrap();
        let missing = JournalId::parse("j-20260101-9999").unwrap();
        assert!(matches!(
            read_journal(&storage, &missing),
            Err(JournalError::NotFound { .. })
        ));
        fs::write(storage.join("j-20260101-0002.json"), b"{not json").unwrap();
        let corrupt = JournalId::parse("j-20260101-0002").unwrap();
        let corrupt_error = read_journal(&storage, &corrupt).unwrap_err();
        assert!(
            matches!(corrupt_error, JournalError::InvalidJson { .. }),
            "{corrupt_error:?}"
        );
        // A record whose id does not match its file name is invalid.
        let mut value = read_journal(&storage, &write.id).unwrap().to_json();
        value["journal_id"] = json!("j-20260101-0003");
        fs::write(
            storage.join("j-20260101-0003.json"),
            serde_json::to_vec_pretty(&value).unwrap(),
        )
        .unwrap();
        let mismatched = JournalId::parse("j-20260101-0004").unwrap();
        fs::write(
            storage.join(format!("{}.json", mismatched.as_str())),
            serde_json::to_vec_pretty(&value).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            read_journal(&storage, &mismatched),
            Err(JournalError::Invalid { .. })
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_keeps_only_records_with_a_real_backup_and_reports_the_rest() {
        let root = temp_root("scan");
        let (storage, backup_id) = backup_for(&root, b"#h\r\nMcu.Name=X\r\n");
        let good = write_journal(
            &storage,
            &json!({
                "in_path": "a.ioc", "out_path": "a.ioc",
                "backup_id": backup_id,
                "changes": [change("ADC1", "Resolution")],
            }),
            1_767_225_600,
        )
        .unwrap();
        // A record naming a backup that does not exist.
        fs::write(
            storage.join("j-20260101-0002.json"),
            serde_json::to_vec_pretty(&json!({
                "backup_id": "0123456789ab",
                "changes": [{"after": "1", "before": "0", "ip": "TIM2", "param": "Prescaler", "status": "applied"}],
                "in_path": "a.ioc",
                "journal_id": "j-20260101-0002",
                "out_path": "a.ioc",
                "timestamp": "2026-01-01T00:00:00Z",
            }))
            .unwrap(),
        )
        .unwrap();
        // A non-journal json and a bad-stem journal.
        fs::write(storage.join("notes.json"), b"{}").unwrap();
        fs::write(storage.join("j-bad.json"), b"{}").unwrap();
        let scan = scan_journals(&storage).expect("scan");
        assert_eq!(scan.records.len(), 1, "{:?}", scan.skipped);
        assert_eq!(scan.records[0].journal_id, good.id);
        assert_eq!(scan.allowed_keys().len(), 1);
        assert_eq!(scan.skipped.len(), 3, "{:?}", scan.skipped);
        let note = scan.skipped_note().expect("observable note");
        assert!(note.contains("3 条 journal"), "{note}");
        let _ = fs::remove_dir_all(&root);
    }
}
