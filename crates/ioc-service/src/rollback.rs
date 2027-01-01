//! `rollback_ioc` — restore one `.ioc` file from a content-addressed backup
//! (R5 second half, T-R5-03 / T-R5-05, contract §4.4 / §7.2 / §7.4 / C2).
//!
//! Scope and boundaries
//! --------------------
//! * **File only.** The whole file is replaced by the backup bytes; key-level undo,
//!   generated code, side-effect directories and CubeMX memory state are *not*
//!   rolled back (`details.scope="file_only"` + `details.not_rolled_back[]`, the
//!   message's first sentence starts with `file only`). No CubeMX launch:
//!   `launches=0` on every path.
//! * `backup_id` **XOR** `journal_id`, exactly one (`C2`). Both or neither is
//!   `E_ARG_MISSING_ARGUMENT`; malformed ids are `E_ARG_BAD_VALUE`. The MCP
//!   `oneOf` in `inputSchema` expresses the same rule, but D1 validation does not
//!   evaluate `oneOf`, so this module is the enforcing copy.
//! * Write-direction authorization (S1/S2 **for writes**, including the
//!   `.iocmcp`/`.iocbak` subtree) runs **before any disk write**; an S2 hit is
//!   `E_PATH_FORBIDDEN` with zero side effects.
//! * The replacement itself is one same-directory temporary file + one atomic
//!   `MoveFileExW(REPLACE_EXISTING)` (Windows) / `rename(2)` (Linux) — see
//!   [`ioc_txn::atomic`]. There is no copy+delete fallback; on failure the target
//!   keeps its bytes and the temp file is removed.
//! * Windows x64 restores share the apply project lock and recheck inputs before
//!   replacement. On all platforms, a pending private edit blocks an otherwise
//!   eligible restore at preflight and again before replacement. Read-only
//!   refusals and no-ops do not acquire the lock or probe pending state.
//!
//! The authorisation view is **per target**: only records whose `in_path` equals
//! the requested `.ioc` (separator-normalised; case-insensitive on Windows) may
//! explain that target's changes. Records for sibling `.ioc` files sharing the
//! same `.iocmcp/` are counted in `details.other_target_journals` and never
//! authorise this file.
//!
//! Assets are resolved through the S7 layout `<工程根>/.iocmcp/.iocbak/`
//! (`<journal_id>.json` records and `<UTC>-<seq>-<stem>.ioc` backups share the
//! directory, contract §7.3). The journal trust logic lives in
//! [`ioc_txn::journal::scan_journals`]; this module only consumes it, so the
//! "what counts as a trustworthy journal" rule has one implementation.

use crate::project_store::{self as store, R5Failure};
use crate::Services;
use ioc_core::{Code, Envelope, Issue, IocFile, Parser, Tool};
use ioc_txn::atomic;
use ioc_txn::backup::{BACKUP_DIR_NAME, backup_id_of, find_backup_by_id, workdir_for};
use ioc_txn::journal::{JournalId, read_journal, scan_journals_for};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// `details.scope` closed set (contract §4.4: exactly one value).
pub const ROLLBACK_SCOPE: &str = "file_only";
/// `details.not_rolled_back[]` closed set (contract §4.4: exactly three values).
pub const NOT_ROLLED_BACK: [&str; 3] = ["generated_code", "sideeffect_dirs", "cubemx_memory"];
/// `E_CONF_ROLLBACK_DIVERGED` (existing contract code; §7.4 folds every journal
/// trust failure into it).
const DIVERGED: Code = Code::EConfRollbackDiverged;

/// Explicit statement shipped in every rollback envelope: journal acceptance is
/// a **consistency** check, not a forgery/authentication boundary.
pub const JOURNAL_TRUST: &str = "consistency_only";

/// Post-replace readback seam.
///
/// Production reads the file back from disk ([`DiskReadback`]); the crate's tests
/// inject a variant that reports different bytes **after a successful atomic
/// replace** so the `E_CONF_NOT_CONVERGED` branch is exercised without any
/// disk-level fault injection. `pub(crate)` only: not part of the public API.
pub(crate) trait Readback {
    fn read(&self, target: &Path) -> Result<Vec<u8>, String>;
}

/// Production readback: read the restored file once.
pub(crate) struct DiskReadback;

impl Readback for DiskReadback {
    fn read(&self, target: &Path) -> Result<Vec<u8>, String> {
        fs::read(target).map_err(|error| format!("回读 {} 失败：{error}", target.display()))
    }
}

/// `rollback_ioc` arguments (same shape as `inputSchema`; no extra fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackArgs {
    pub ioc_path: String,
    /// Exactly one of `backup_id` / `journal_id` is `Some` (C2).
    pub backup_id: Option<String>,
    pub journal_id: Option<String>,
}

impl RollbackArgs {
    /// Strict decode. Argument-shape failures never touch the filesystem.
    pub(crate) fn from_json(value: &Value) -> Result<RollbackArgs, R5Failure> {
        let object = value.as_object().ok_or_else(|| {
            R5Failure::new(Code::EArgBadType, "arguments 必须是对象", "bad_type")
        })?;
        for key in object.keys() {
            if !matches!(key.as_str(), "ioc_path" | "backup_id" | "journal_id") {
                return Err(R5Failure::new(
                    Code::EArgUnknownParam,
                    format!("rollback_ioc 不接受字段 {key:?}"),
                    "unknown_parameter",
                )
                .detail("field", store::json_string(key)));
            }
        }
        let ioc_path = required_string(object, "ioc_path")?;
        let backup_id = optional_string(object, "backup_id")?;
        let journal_id = optional_string(object, "journal_id")?;
        if let Some(raw) = &backup_id {
            if !is_backup_id(raw) {
                return Err(bad_value(
                    "backup_id 必须是 12 位小写 hex（sha256 前缀）",
                    "backup_id",
                ));
            }
        }
        if let Some(raw) = &journal_id {
            if JournalId::parse(raw).is_err() {
                return Err(bad_value(
                    "journal_id 形态必须是 `j-<UTC YYYYMMDD>-<4+ 位序号>`",
                    "journal_id",
                ));
            }
        }
        // C2：恰好其一。两个都给 / 都不给都不是「合法调用」。
        if backup_id.is_some() == journal_id.is_some() {
            return Err(R5Failure::new(
                Code::EArgMissingArgument,
                "backup_id 与 journal_id 必须恰好给一个（C2：二者互斥）",
                "xor_violation",
            )
            .detail("backup_id_present", json!(backup_id.is_some()))
            .detail("journal_id_present", json!(journal_id.is_some()))
            .detail("required", json!("backup_id XOR journal_id")));
        }
        Ok(RollbackArgs {
            ioc_path,
            backup_id,
            journal_id,
        })
    }
}

fn required_string(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<String, R5Failure> {
    let value = object.get(key).ok_or_else(|| {
        R5Failure::new(
            Code::EArgMissingArgument,
            format!("缺少必填字段 {key}"),
            "missing_argument",
        )
        .detail("field", store::json_string(key))
    })?;
    let text = value.as_str().ok_or_else(|| {
        R5Failure::new(Code::EArgBadType, format!("{key} 必须是字符串"), "bad_type")
            .detail("field", store::json_string(key))
    })?;
    if text.is_empty() {
        return Err(bad_value(format!("{key} 不能为空"), key));
    }
    Ok(text.to_string())
}

fn optional_string(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<String>, R5Failure> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => {
            Err(bad_value(format!("{key} 不能为空字符串"), key))
        }
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(R5Failure::new(
            Code::EArgBadType,
            format!("{key} 必须是字符串"),
            "bad_type",
        )
        .detail("field", store::json_string(key))),
    }
}

fn bad_value(message: impl Into<String>, field: &'static str) -> R5Failure {
    R5Failure::new(Code::EArgBadValue, message, "bad_value")
        .detail("field", store::json_string(field))
}

fn is_backup_id(raw: &str) -> bool {
    raw.len() == 12
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Public entry: always returns a finished 16-key envelope.
pub fn rollback_ioc(services: &Services, args: &Value) -> Envelope {
    rollback_ioc_with(services, args, &DiskReadback)
}

/// Same entry with an injectable post-replace readback (`pub(crate)`, tests only).
pub(crate) fn rollback_ioc_with(
    services: &Services,
    args: &Value,
    readback: &dyn Readback,
) -> Envelope {
    let started = Instant::now();
    let args = match RollbackArgs::from_json(args) {
        Ok(args) => args,
        Err(failure) => return failure.into_envelope(Tool::RollbackIoc),
    };
    match rollback_inner(services, &args, started, readback) {
        Ok(envelope) => envelope,
        Err(failure) => failure.into_envelope(Tool::RollbackIoc),
    }
}

/// Everything the write path resolved before deciding to replace anything.
struct Resolution {
    target: PathBuf,
    target_sha256: String,
    backup_path: PathBuf,
    backup_sha256: String,
    backup_id: String,
    journal_id: Option<String>,
}

struct PreparedRollback {
    resolution: Resolution,
    restore: Option<Restore>,
}

struct Restore {
    workdir: PathBuf,
    backup_bytes: Vec<u8>,
    explained: BTreeSet<String>,
    notes: Vec<String>,
}

fn rollback_inner(
    services: &Services,
    args: &RollbackArgs,
    started: Instant,
    readback: &dyn Readback,
) -> Result<Envelope, R5Failure> {
    let checked = prepare_rollback(services, args)?;
    if let Some(restore) = &checked.restore {
        store::require_no_pending_edit(&restore.workdir, DIVERGED, "preflight")
            .map_err(|failure| failure.detail("scope", store::json_string(ROLLBACK_SCOPE)))?;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    if checked.restore.is_some() {
        let PreparedRollback { resolution, restore } = checked;
        drop(restore); // Only the preflight resolution, not its backup copy, survives the wait.
        return restore_with_project_lock(services, args, &resolution, started, readback);
    }
    // A read-only no-op needs no lock. Non-Windows retains standalone rollback:
    // there is no verified apply lock backend or apply writer on that platform.
    finish_rollback(checked, started, readback)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn restore_with_project_lock(
    services: &Services,
    args: &RollbackArgs,
    initial: &Resolution,
    started: Instant,
    readback: &dyn Readback,
) -> Result<Envelope, R5Failure> {
    let project = initial.target.parent().expect("authorized input has a project root");
    let lock = crate::apply::acquire_edit_lock(project)?;
    let result = (|| {
        // Resolve all inputs again under the shared lock, including journal trust.
        let locked = prepare_rollback(services, args)?;
        if locked.resolution.target != initial.target
            || locked.resolution.backup_id != initial.backup_id
            || locked.resolution.backup_sha256 != initial.backup_sha256
            || (locked.restore.is_some() && locked.resolution.target_sha256 != initial.target_sha256)
        {
            return Err(diverged("等工程锁期间源或备份已变动，请重新检查回滚目标", "rollback_inputs_changed")
                .detail("stage", store::json_string("locked_recheck")));
        }
        finish_rollback(locked, started, readback)
    })();
    use ioc_txn::lock::ReleaseOutcome;
    let release = lock.release();
    if !matches!(release, Ok(ReleaseOutcome::Removed)) {
        let note = format!("工程锁释放未确认，后续操作前需人工检查：{release:?}");
        return match result {
            Ok(envelope) => Ok(envelope.with_note(note)),
            Err(failure) => Err(failure.note(note)),
        };
    }
    result
}

fn prepare_rollback(services: &Services, args: &RollbackArgs) -> Result<PreparedRollback, R5Failure> {
    // ---- 1. 读授权 + 静态核对 + 读目标字节（零写）--------------------------
    let target = store::authorize_input(services, &args.ioc_path)?;
    let target_bytes = store::read_input(&target)?;
    let target_sha256 = ioc_core::sha256::sha256_hex(&target_bytes);

    // ---- 2. 写方向授权（含 .iocmcp/.iocbak 子目录）——任何写盘之前 -------
    // `authorize_input` 只过读方向；S2 只禁写，所以 `C:\ST\STM32CubeMX` 下的
    // 工程能通过读授权。下面三处是接下来会读/写的写方向能力：工程工作目录、
    // 事务目录（journal+备份）、目标 .ioc 本身。任一命中 S2 ⇒ 零落盘拒绝。
    let workdir = workdir_for(&target).map_err(|error| {
        R5Failure::new(
            Code::EPathForbidden,
            format!("无法定位工程工作目录：{error}"),
            "workdir_resolve",
        )
        .detail("path", store::json_string(&store::posix(&target)))
    })?;
    let storage = workdir.join(BACKUP_DIR_NAME);
    store::authorize_output(services, &workdir)?;
    store::authorize_output(services, &storage)?;
    store::authorize_output(services, &target)?;

    // ---- 3. journal / backup 解析（只读）---------------------------------
    let posix_target = store::posix(&target);
    let (backup_id, journal_id) = match (&args.journal_id, &args.backup_id) {
        (Some(raw), None) => {
            let id = JournalId::parse(raw).map_err(|error| {
                bad_value(
                    format!("journal_id 形态非法：{error}"),
                    "journal_id",
                )
            })?;
            let record = read_journal(&storage, &id).map_err(|error| {
                let reason = match error {
                    ioc_txn::journal::JournalError::NotFound { .. } => "journal_missing",
                    _ => "journal_invalid",
                };
                diverged(
                    format!("journal 缺失或不可取回（{reason}）：{raw}：{error}"),
                    reason,
                )
                    .detail("journal_id", store::json_string(raw))
                    .detail("stage", store::json_string("journal_lookup"))
                    .detail("journal_dir", store::json_string(&store::posix(&storage)))
            })?;
            if record.in_path != posix_target {
                return Err(diverged(
                    format!(
                        "journal 绑定的 in_path 与请求不一致（journal={}，请求={posix_target}）",
                        record.in_path
                    ),
                    "journal_path_mismatch",
                )
                .detail("journal_id", store::json_string(raw))
                .detail("stage", store::json_string("journal_lookup"))
                .detail("journal_in_path", store::json_string(&record.in_path))
                .detail("request_ioc_path", store::json_string(&posix_target)));
            }
            (record.backup_id.clone(), Some(id.as_str().to_string()))
        }
        (None, Some(raw)) => (raw.clone(), None),
        // `from_json` already rejected both/neither.
        _ => unreachable!("XOR is validated during decoding"),
    };
    let backup_path = find_backup_by_id(&storage, &backup_id)
        .map_err(|error| {
            diverged(
                format!("backup_id 反查失败：{error}"),
                "backup_lookup_failed",
            )
                .detail("backup_id", store::json_string(&backup_id))
                .detail("stage", store::json_string("backup_lookup"))
        })?
        .ok_or_else(|| {
            diverged(
                format!("找不到匹配 backup_id={backup_id} 的备份（§7.4）"),
                "backup_not_found",
            )
            .detail("backup_id", store::json_string(&backup_id))
            .detail("stage", store::json_string("backup_lookup"))
            .detail("backup_dir", store::json_string(&store::posix(&storage)))
        })?;
    let backup_bytes = fs::read(&backup_path).map_err(|error| {
        diverged(
            format!("备份 {} 读取失败：{error}", backup_path.display()),
            "backup_read_failed",
        )
        .detail("backup_id", store::json_string(&backup_id))
        .detail("stage", store::json_string("backup_read"))
    })?;
    let backup_sha256 = ioc_core::sha256::sha256_hex(&backup_bytes);
    if backup_id_of(&backup_bytes) != backup_id {
        return Err(diverged(
            "备份内容与 backup_id 不一致（反查期间被替换）",
            "backup_id_mismatch",
        )
            .detail("backup_id", store::json_string(&backup_id))
            .detail("observed_backup_id", store::json_string(&backup_id_of(&backup_bytes)))
            .detail("stage", store::json_string("backup_verify")));
    }
    let resolution = Resolution {
        target,
        target_sha256: target_sha256.clone(),
        backup_path,
        backup_sha256: backup_sha256.clone(),
        backup_id: backup_id.clone(),
        journal_id: journal_id.clone(),
    };

    // ---- 4. 幂等：目标已等于备份 ⇒ OK_NOOP（零写，不触发分歧/覆盖）--------
    if target_sha256 == backup_sha256 {
        return Ok(PreparedRollback { resolution, restore: None });
    }

    // ---- 5. 分歧校验（零写）---------------------------------------------
    let scan = scan_journals_for(&storage, &posix_target).map_err(|error| {
        diverged(
            format!("历史 journal 扫描失败（保守拒绝）：{error}"),
            "journal_scan_failed",
        )
        .detail("stage", store::json_string("journal_scan"))
    })?;
    let allowed = scan.allowed_keys();
    let actual = semantic_diff_keys(&target_bytes, &backup_bytes)?;
    let diverged_keys: Vec<String> = actual.difference(&allowed).cloned().collect();
    let notes: Vec<String> = scan.skipped_note().into_iter().collect();
    if allowed.is_empty() || !diverged_keys.is_empty() {
        let (reason, message) = if allowed.is_empty() {
            (
                "no_trustworthy_journal",
                "没有可信的 apply journal：首次回滚按契约一律视为分歧，拒绝静默覆盖",
            )
        } else {
            (
                "unexplained_change",
                "目标出现历史 apply 记录之外的键变更，拒绝静默覆盖",
            )
        };
        let mut failure = diverged(message.to_string(), reason)
            .detail("backup_id", store::json_string(&backup_id))
            .detail("backup_sha256", store::json_string(&backup_sha256))
            .detail("target_sha256", store::json_string(&target_sha256))
            .detail(
                "diverged_keys",
                Value::Array(
                    diverged_keys
                        .iter()
                        .map(|key| store::json_string(key))
                        .collect(),
                ),
            )
            .detail("allowed_keys_count", json!(allowed.len()))
            .detail("matched_journals", json!(scan.records.len()))
            .detail(
                "other_target_journals",
                json!(scan.other_targets.len()),
            )
            .detail("journal_trust", store::json_string(JOURNAL_TRUST))
            .data("restored_to", store::json_string(&store::posix(&resolution.target)))
            .data(
                "from_backup",
                store::json_string(&store::posix(&resolution.backup_path)),
            )
            .data("backup_id", store::json_string(&backup_id))
            .note("只回滚文件：生成代码/副产物/CubeMX 内存态不在回滚范围");
        if let Some(note) = notes.first() {
            failure = failure.note(note.clone());
        }
        return Err(failure);
    }

    Ok(PreparedRollback {
        resolution,
        restore: Some(Restore { workdir, backup_bytes, explained: actual, notes }),
    })
}

fn finish_rollback(
    checked: PreparedRollback,
    started: Instant,
    readback: &dyn Readback,
) -> Result<Envelope, R5Failure> {
    let PreparedRollback { resolution, restore } = checked;
    let Some(Restore { workdir, backup_bytes, explained, notes }) = restore else {
        return Ok(noop_envelope(&resolution, started));
    };
    let backup_id = &resolution.backup_id;
    let backup_sha256 = &resolution.backup_sha256;

    // ---- 6. 原子替换（同目录 temp + 单次 rename；无 copy+delete 回退）----
    // Windows holds the project lock here. Standalone rollback also re-probes
    // immediately before writing, but does not acquire a new platform lock.
    store::require_no_pending_edit(&workdir, DIVERGED, "before_replace")
        .map_err(|failure| failure.detail("scope", store::json_string(ROLLBACK_SCOPE)))?;
    match atomic::atomic_replace(&resolution.target, &backup_bytes) {
        Ok(()) => {}
        Err(error) => {
            let raw = error.raw_os_error();
            let forbidden = matches!(raw, Some(5) | Some(32) | Some(33));
            let code = if forbidden {
                Code::EPathForbidden
            } else {
                Code::EPathNotFound
            };
            let mut failure = R5Failure::new(
                code,
                format!(
                    "原子替换 {} 失败：{error}；目标与备份均保留原样",
                    store::posix(&resolution.target)
                ),
                "atomic_replace_io",
            )
            .detail("target", store::json_string(&store::posix(&resolution.target)))
            .detail("backup_id", store::json_string(&backup_id))
            .detail("stage", store::json_string("atomic_replace"));
            if let Some(raw) = raw {
                failure = failure.detail("raw_os_error", json!(raw));
            }
            return Err(failure.note(
                "失败语义：目标字节未被替换（同目录临时文件已清理），备份仍在 .iocbak/",
            ));
        }
    }

    // ---- 7. 替换后确认（绝不把未确认当成功）-----------------------------
    let restored = readback.read(&resolution.target).map_err(|error| {
        R5Failure::new(
            Code::EPathNotFound,
            format!("替换后回读失败：{error}"),
            "readback_io",
        )
        .detail("stage", store::json_string("readback"))
        .detail(
            "target",
            store::json_string(&store::posix(&resolution.target)),
        )
    })?;
    let restored_sha256 = ioc_core::sha256::sha256_hex(&restored);
    if &restored_sha256 != backup_sha256 {
        return Err(R5Failure::new(
            Code::EConfNotConverged,
            format!(
                "原子替换已执行，但回读 {} 的 sha256 与备份不符（{restored_sha256} != {backup_sha256}）；\
                 不要重复回滚或删除备份，先人工核对",
                store::posix(&resolution.target)
            ),
            "rollback_unconfirmed",
        )
        .detail("status", store::json_string("committed_unconfirmed"))
        .detail("committed", json!(true))
        .detail("retry_safe", json!(false))
        .detail(
            "target",
            store::json_string(&store::posix(&resolution.target)),
        )
        .detail("backup_id", store::json_string(&backup_id))
        .detail("restored_sha256", store::json_string(&restored_sha256))
        .detail("backup_sha256", store::json_string(&backup_sha256))
        .note("committed=true：替换已发生；不得再写第二遍，也不得删除备份"));
    }

    Ok(ok_envelope(
        &resolution,
        &restored_sha256,
        &explained,
        notes,
        started,
    ))
}

/// Semantic keys whose values differ between the target bytes and the backup.
///
/// Uses the same in-memory model as the rest of the service (`Parser::Fast`; the
/// file is a third-party-modified candidate, not necessarily canonical). A parse
/// failure is a conservative divergence (`diff_unavailable`), never "no diff".
fn semantic_diff_keys(target: &[u8], backup: &[u8]) -> Result<BTreeSet<String>, R5Failure> {
    let parse = |bytes: &[u8], role: &str| {
        IocFile::parse(bytes, Parser::Fast).map_err(|error| {
            diverged(
                format!("分歧校验无法完成（{role} 解析失败，保守拒绝）：{error}"),
                "diff_unavailable",
            )
            .detail("stage", store::json_string("divergence"))
            .detail("role", store::json_string(role))
        })
    };
    let target_file = parse(target, "target")?;
    let backup_file = parse(backup, "backup")?;
    let mut keys = BTreeSet::new();
    for (key, value) in &target_file.entries {
        if backup_file.entries.get(key) != Some(value) {
            keys.insert(key.clone());
        }
    }
    for key in backup_file.entries.keys() {
        if !target_file.entries.contains_key(key) {
            keys.insert(key.clone());
        }
    }
    Ok(keys)
}

fn diverged(message: impl Into<String>, reason: &'static str) -> R5Failure {
    R5Failure::new(DIVERGED, message, reason)
        .detail("reason", store::json_string(reason))
        .detail("scope", store::json_string(ROLLBACK_SCOPE))
}

fn details_of(resolution: &Resolution) -> Vec<(&'static str, Value)> {
    vec![
        ("scope", store::json_string(ROLLBACK_SCOPE)),
        (
            "not_rolled_back",
            Value::Array(
                NOT_ROLLED_BACK
                    .iter()
                    .map(|item| store::json_string(item))
                    .collect(),
            ),
        ),
        (
            "restored_to",
            store::json_string(&store::posix(&resolution.target)),
        ),
        (
            "from_backup",
            store::json_string(&store::posix(&resolution.backup_path)),
        ),
        ("backup_id", store::json_string(&resolution.backup_id)),
        ("journal_trust", store::json_string(JOURNAL_TRUST)),
        (
            "journal_id",
            match &resolution.journal_id {
                Some(id) => store::json_string(id),
                None => Value::Null,
            },
        ),
    ]
}

fn ok_envelope(
    resolution: &Resolution,
    restored_sha256: &str,
    actual: &BTreeSet<String>,
    notes: Vec<String>,
    started: Instant,
) -> Envelope {
    let message = format!(
        "file only: 已从备份还原 .ioc（backup_id={}）；生成代码/副产物/内存态不在回滚范围",
        resolution.backup_id
    );
    let mut envelope = Envelope::from_code_issues(Code::Ok, Vec::<Issue>::new(), Tool::RollbackIoc)
        .with_message(message)
        .with_elapsed_s(started.elapsed().as_secs_f64())
        .with_launches(0)
        .with_detail("state", store::json_string("restored"))
        .with_detail("committed", json!(true))
        .with_detail("content_changed", json!(true))
        .with_detail(
            "restored_sha256",
            store::json_string(restored_sha256),
        )
        .with_detail(
            "previous_sha256",
            store::json_string(&resolution.target_sha256),
        )
        .with_detail(
            "explained_keys",
            Value::Array(actual.iter().map(|key| store::json_string(key)).collect()),
        )
        .with_data(
            "restored_to",
            store::json_string(&store::posix(&resolution.target)),
        )
        .with_data(
            "from_backup",
            store::json_string(&store::posix(&resolution.backup_path)),
        )
        .with_data(
            "backup_id",
            store::json_string(&resolution.backup_id),
        )
        .with_data(
            "restored_sha256",
            store::json_string(restored_sha256),
        )
        .with_data("scope", store::json_string(ROLLBACK_SCOPE))
        .with_artifacts(vec![resolution.target.clone()])
        .with_note(
            "journal_trust=consistency_only：journal 只提供形态与备份关联的一致性，不是防伪造边界；\
             安全依赖 .iocmcp 目录的权限/属主",
        )
        .with_note("只回滚文件：不还原生成代码、副产物目录与 CubeMX 内存态（details.not_rolled_back）")
        .with_note(
            "回滚前已做分歧校验：目标与备份的语义键差异全部能由可信 apply journal 解释；\
             字节级差异（注释头/行尾/键序）不参与分歧判定",
        );
    for (key, value) in details_of(resolution) {
        envelope = envelope.with_detail(key, value);
    }
    for note in notes {
        envelope = envelope.with_note(note);
    }
    envelope
}

fn noop_envelope(resolution: &Resolution, started: Instant) -> Envelope {
    let message = "file only: 目标 sha256 已等于备份，无需回滚（OK_NOOP）";
    let mut envelope =
        Envelope::from_code_issues(Code::OkNoop, Vec::<Issue>::new(), Tool::RollbackIoc)
            .with_message(message)
            .with_elapsed_s(started.elapsed().as_secs_f64())
            .with_launches(0)
            .with_detail("state", store::json_string("already_restored"))
            .with_detail("committed", json!(false))
            .with_detail("content_changed", json!(false))
            .with_detail(
                "restored_sha256",
                store::json_string(&resolution.backup_sha256),
            )
            .with_data(
                "restored_to",
                store::json_string(&store::posix(&resolution.target)),
            )
            .with_data(
                "from_backup",
                store::json_string(&store::posix(&resolution.backup_path)),
            )
            .with_data(
                "backup_id",
                store::json_string(&resolution.backup_id),
            )
            .with_data(
                "restored_sha256",
                store::json_string(&resolution.backup_sha256),
            )
            .with_data("scope", store::json_string(ROLLBACK_SCOPE))
            .with_note("幂等：目标已是备份字节，本次零写（artifacts 为空）")
            .with_note(
                "journal_trust=consistency_only：journal 只提供形态与备份关联的一致性，\
                 不是防伪造边界；安全依赖 .iocmcp 目录的权限/属主",
            )
            .with_note("只回滚文件：生成代码/副产物/CubeMX 内存态不在回滚范围");
    for (key, value) in details_of(resolution) {
        envelope = envelope.with_detail(key, value);
    }
    envelope
}

#[cfg(test)]
mod tests;
