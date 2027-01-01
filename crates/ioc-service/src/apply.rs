//! `apply_changes`（T-R5-04 服务层第一批）。契约上它是**唯一**允许写 `.ioc` 的工具。
//! 默认仍是「校验并登记事务」：写 backup + receipt、返回 `OK_NOOP`，不重写 `.ioc`。
//! 只有显式设置 `IOCRS_APPLY_VERIFIED_WRITE=1` 时，才执行**标量事务**写入（1–200 个键）：
//! 已有键、字符串值、非表 A/B、严格规范字节，经 `ioc_txn::edit::commit` 完成
//! 备份 → 原子替换 → journal 确认；其它计划一律 fail-closed。
//!
//! 仍未接入：多变更/`pin`/`mode`/`dma`/`nvic` 展开器、环境版本闸、CubeMX runner、
//! `G5c #4` 完整 patch 落地。这些都在文档 §边界/§未证事项登记。

use crate::project_store::{self as store, R5Failure};
use crate::Services;
use ioc_core::{Code, Envelope, Issue, IocFile, Parser, Receipt, Tool};
use ioc_txn::backup::{
    BACKUP_DIR_NAME, RECEIPT_DIR_NAME, backup_source, now_secs, write_receipt,
};
use ioc_txn::edit::{VerifiedEdit, commit as commit_edit};
use ioc_txn::lock::{LockError, acquire_lock};
use ioc_txn::plan::{
    CheckedPlanPayload, PLAN_TTL_SECS, TimeContext,
};
use ioc_txn::plan_store::{PlanReadOutcome, PlanStoreRead};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// 等锁上限：本批没有 `timeout_s` 入参（schema 不改），固定 2 s。
pub const LOCK_WAIT: Duration = Duration::from_secs(2);
/// 取锁整体截止（等锁上限 + 余量）；不新增入参。
const LOCK_DEADLINE: Duration = Duration::from_secs(5);

/// 首版真实写入开关由装配点注入（CLI 读 `IOCRS_APPLY_VERIFIED_WRITE`），默认登记。
pub const VERIFIED_WRITE_ENV: &str = "IOCRS_APPLY_VERIFIED_WRITE";

/// `apply_changes` 的入参（与 `inputSchema` 同形）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyArgs {
    pub ioc_path: String,
    /// `plan_changes` 返回的 `data.plan` 对象。
    pub plan: Value,
    /// C3：每次必填，不接受「已确认过」的跳过路径。
    pub human_ack_id: String,
    /// 写盘前期望的 `.ioc` sha256（64 位小写 hex）。
    pub expected_sha256: String,
}

impl ApplyArgs {
    pub(crate) fn from_json(value: &Value) -> Result<ApplyArgs, R5Failure> {
        let object = value.as_object().ok_or_else(|| {
            R5Failure::new(Code::EArgBadType, "arguments 必须是对象", "bad_type")
        })?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "ioc_path" | "plan" | "human_ack_id" | "expected_sha256"
            ) {
                return Err(R5Failure::new(
                    Code::EArgUnknownParam,
                    format!("apply_changes 不接受字段 {key:?}"),
                    "unknown_parameter",
                )
                .detail("field", store::json_string(key)));
            }
        }
        let ioc_path = required_string(object, "ioc_path")?;
        let expected_sha256 = required_string(object, "expected_sha256")?;
        if !is_lower_hex_64(&expected_sha256) {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                "expected_sha256 必须是 64 位小写 hex",
                "bad_value",
            )
            .detail("field", store::json_string("expected_sha256")));
        }
        // C3：human_ack_id 每次必填；缺失是「缺必需确认」，不是普通缺参。
        let human_ack_id = match object.get("human_ack_id") {
            None | Some(Value::Null) => {
                return Err(R5Failure::new(
                    Code::EConfRequired,
                    "缺 human_ack_id：人类确认票据不可由工具自行构造（C3，每次必填）",
                    "missing_human_ack",
                )
                .detail("field", store::json_string("human_ack_id")));
            }
            Some(Value::String(text)) if text.trim().is_empty() => {
                return Err(R5Failure::new(
                    Code::EConfRequired,
                    "human_ack_id 不能为空（C3，每次必填）",
                    "empty_human_ack",
                )
                .detail("field", store::json_string("human_ack_id")));
            }
            Some(Value::String(text)) => text.clone(),
            Some(_) => {
                return Err(R5Failure::new(
                    Code::EArgBadType,
                    "human_ack_id 必须是字符串",
                    "bad_type",
                )
                .detail("field", store::json_string("human_ack_id")));
            }
        };
        let plan = match object.get("plan") {
            None | Some(Value::Null) => {
                return Err(R5Failure::new(
                    Code::EArgMissingArgument,
                    "缺少必填字段 plan（plan_changes 返回的 data.plan）",
                    "missing_argument",
                )
                .detail("field", store::json_string("plan")));
            }
            Some(Value::Object(map)) => Value::Object(map.clone()),
            Some(_) => {
                return Err(R5Failure::new(
                    Code::EArgBadType,
                    "plan 必须是对象",
                    "bad_type",
                )
                .detail("field", store::json_string("plan")));
            }
        };
        Ok(ApplyArgs {
            ioc_path,
            plan,
            human_ack_id,
            expected_sha256,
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
        return Err(
            R5Failure::new(Code::EArgBadValue, format!("{key} 不能为空"), "bad_value")
                .detail("field", store::json_string(key)),
        );
    }
    Ok(text.to_string())
}

/// 正式入口：返回**已成型**的 16 键信封。
pub fn apply_changes(services: &Services, args: &Value) -> Envelope {
    let started = Instant::now();
    let args = match ApplyArgs::from_json(args) {
        Ok(args) => args,
        Err(failure) => return failure.into_envelope(Tool::ApplyChanges),
    };
    match apply_inner(services, &args, started, || {}) {
        Ok(envelope) => envelope,
        Err(failure) => failure.into_envelope(Tool::ApplyChanges),
    }
}

fn apply_inner(
    services: &Services,
    args: &ApplyArgs,
    started: Instant,
    before_lock: impl FnOnce(),
) -> Result<Envelope, R5Failure> {
    // ---- 0. 论域断言：取锁与过环境闸之前，零落盘 -------------------------
    let path = store::authorize_input(services, &args.ioc_path)?;
    let bytes = store::read_input(&path)?;
    let source_sha256 = ioc_core::sha256::sha256_hex(&bytes);
    let posix_path = store::posix(&path);
    let file = IocFile::parse(&bytes, Parser::Strict).map_err(|error| {
        R5Failure::new(
            Code::ECfgCorrupt,
            format!("`{posix_path}` 不在写盘论域：严格解析失败：{error}"),
            "strict_parse_failed",
        )
        .detail("stage", store::json_string("domain"))
        .detail("ioc_path", store::json_string(&posix_path))
    })?;
    let roundtrip = file.to_bytes();
    if roundtrip != bytes {
        return Err(R5Failure::new(
            Code::ECfgCorrupt,
            format!(
                "`{posix_path}` 不是 CubeMX 规范落盘字节：read→write 往返不等（{} → {} 字节）；\
                 apply 拒绝写入，零落盘",
                bytes.len(),
                roundtrip.len()
            ),
            "noncanonical_input",
        )
        .detail("stage", store::json_string("domain"))
        .detail("ioc_path", store::json_string(&posix_path))
        .detail("source_bytes", json!(bytes.len()))
        .detail("roundtrip_bytes", json!(roundtrip.len()))
        .note("论域 = CubeMX 规范落盘文件；本版本不提供 raw 保真路径"));
    }

    // ---- 0b. 事务目录写授权（取锁之前；S2 命中即零落盘）------------------
    // `authorize_input` 只过读方向，而 S2 只禁写；apply 会在 `.iocmcp` 下创建
    // lock/backup/receipt，所以必须先用同一套 guard 过写方向。
    let workdir = store::authorize_workdir(services, &path)?;

    // ---- 1. plan 绑定校验（不取锁；纯内存，零落盘）-----------------------
    let checked = CheckedPlanPayload::validate_data(args.plan.clone()).map_err(|error| {
        R5Failure::new(
            Code::EConfPlanStale,
            format!("注入的 plan 不满足记录域校验：{error}；必须重新 plan"),
            "plan_invalid",
        )
    })?;
    let data = checked.data();
    let plan_id = checked.id().as_str().to_string();
    let plan_ioc_path = data
        .get("ioc_path")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if plan_ioc_path != posix_path {
        return Err(R5Failure::new(
            Code::EConfPlanStale,
            format!("plan 绑定的 ioc_path 与请求不一致：plan={plan_ioc_path} 请求={posix_path}"),
            "plan_path_mismatch",
        )
        .detail("plan_id", store::json_string(&plan_id))
        .detail("plan_ioc_path", store::json_string(plan_ioc_path))
        .detail("request_ioc_path", store::json_string(&posix_path)));
    }
    let plan_source = data
        .get("source_sha256")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if plan_source != source_sha256 || args.expected_sha256 != source_sha256 {
        return Err(source_drift(&plan_id, plan_source, &args.expected_sha256, &source_sha256));
    }

    // ---- 2. plan 存储的新鲜度（记录存在才核对；缺失则以注入 plan 为准）----
    let plans_dir = ioc_txn::backup::workdir_for(&path)
        .map_err(|error| {
            R5Failure::new(
                Code::EPathForbidden,
                format!("无法定位工程工作目录：{error}"),
                "workdir_resolve",
            )
        })?
        .join(ioc_txn::backup::PLANS_DIR_NAME);
    let now = now_secs();
    let time = TimeContext {
        now,
        last_observed: None,
    };
    let store_before_lock = check_store_freshness(&plans_dir, &checked, time)?;
    store::require_no_pending_edit(&workdir, Code::EConfNotConverged, "preflight")?;

    // ---- 3. 工程锁（先断言、后取锁：断言失败时一个目录都不会创建）--------
    let project_root = path.parent().ok_or_else(|| {
        R5Failure::new(
            Code::EArgBadValue,
            format!("ioc_path 没有父目录：{posix_path}"),
            "bad_path",
        )
    })?;
    before_lock();
    let lock = acquire_edit_lock(project_root)?;
    let lock_path = store::posix(lock.path());
    let result = (|| {
        store::verify_plain_input(&path)?;
        let locked_bytes = store::read_input(&path)?;
        if locked_bytes != bytes {
            return Err(source_drift(
                &plan_id,
                plan_source,
                &args.expected_sha256,
                &ioc_core::sha256::sha256_hex(&locked_bytes),
            ));
        }
        let locked_now = now_secs();
        let store_freshness = check_store_freshness(
            &plans_dir,
            &checked,
            TimeContext { now: locked_now, last_observed: Some(now) },
        )?;
        if matches!(store_before_lock, StoreFreshness::Fresh { .. })
            && store_freshness != store_before_lock
        {
            return Err(R5Failure::new(
                Code::EConfPlanStale,
                "取锁前后计划记录不一致，必须重新 plan",
                "plan_store_changed",
            )
            .detail("plan_id", store::json_string(&plan_id)));
        }
        store::require_no_pending_edit(&workdir, Code::EConfNotConverged, "locked_recheck")?;
        let written = write_under_lock(
            &lock, &path, &locked_bytes, &source_sha256, &workdir, args, &plan_id, data,
            services.apply_verified_write, locked_now,
        )?;
        Ok((written, store_freshness))
    })();

    // ---- 4. 释放锁（显式释放以记录结果；Drop 仍兜底）---------------------
    let release = lock.release();
    let release_note = match release {
        Ok(outcome) => format!("{outcome:?}"),
        Err(error) => format!("release_failed: {error}"),
    };
    let (written, store_freshness) = result?;
    Ok(success_envelope(
        written,
        args,
        &plan_id,
        &posix_path,
        &source_sha256,
        &lock_path,
        &release_note,
        &store_freshness,
        started,
    ))
}

fn source_drift(plan_id: &str, plan_source: &str, expected: &str, actual: &str) -> R5Failure {
    R5Failure::new(
        Code::EConfPlanStale,
        "源文件 sha256 与 expected_sha256 / plan 记录不符，必须重新 plan",
        "source_drift",
    )
    .detail("plan_id", store::json_string(plan_id))
    .detail("plan_source_sha256", store::json_string(plan_source))
    .detail("expected_sha256", store::json_string(expected))
    .detail("actual_sha256", store::json_string(actual))
}

/// 写出两种结局：默认登记（OK_NOOP）或已核验的单标量替换。
enum WrittenOutcome {
    Registered(Written),
    Committed(Committed),
}

struct Committed {
    keys: usize,
    journal_id: String,
    journal_path: PathBuf,
    backup_id: String,
    backup_path: Option<PathBuf>,
    applied_sha256: String,
}

/// 计算单标量替换后的字节。只接受“一个已有键、字符串值、非表 A/B、值确实变化”。
fn scalar_after(before: &[u8], data: &Value) -> Result<(Vec<String>, Vec<u8>), R5Failure> {
    let changes = data
        .get("changes_echo")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            R5Failure::new(Code::EArgBadValue, "plan 缺少 changes_echo", "unsupported_plan_shape")
        })?;
    if changes.is_empty() {
        return Err(R5Failure::new(
            Code::EArgBadValue,
            "plan 必须至少包含一个变更",
            "empty_changes",
        ));
    }
    let mut model = IocFile::parse(before, Parser::Strict).map_err(|error| {
        R5Failure::new(
            Code::ECfgCorrupt,
            format!("严格解析失败：{error}"),
            "strict_parse_failed",
        )
    })?;
    if model.to_bytes() != before {
        return Err(R5Failure::new(
            Code::ECfgCorrupt,
            "目标字节不是规范往返形态，拒绝真实写入",
            "noncanonical_input",
        ));
    }
    let mut keys = Vec::with_capacity(changes.len());
    for change in changes {
        let kind = change.get("kind").and_then(Value::as_str).unwrap_or_default();
        let read = |key: &str| change.get(key).and_then(Value::as_str).map(str::trim);
        let field = match kind {
            "ip_param" => format!("{}.{}", read("ip").unwrap_or_default(), read("param").unwrap_or_default()),
            "gpio_param" => format!("{}.{}", read("pin").unwrap_or_default(), read("param").unwrap_or_default()),
            _ => {
                return Err(R5Failure::new(
                    Code::EArgBadValue,
                    format!("真实写入暂不支持变更类型 {kind:?}"),
                    "unsupported_change_kind",
                )
                .detail("kind", store::json_string(kind)));
            }
        };
        if crate::plan::hard_rejected_field(change).is_some() {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                format!("不能直接写入 {field}：契约 §8.3 表 A"),
                "forbidden_field",
            )
            .detail("field", store::json_string(&field)));
        }
        if crate::plan::table_b_field(change).is_some() {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                format!("{field} 属表 B（unverified），真实写入拒绝；请先取得实测依据"),
                "unverified_write_blocked",
            )
            .detail("field", store::json_string(&field)));
        }
        let Some(value) = change
            .get("value")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty() && !text.contains(['\r', '\n']))
        else {
            return Err(R5Failure::new(
                Code::EArgBadType,
                "真实写入只接受非空、无换行的字符串 value",
                "bad_value",
            )
            .detail("field", store::json_string(&field)));
        };
        if keys.iter().any(|seen| seen == &field) {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                format!("同一目标键 {field} 在计划中出现多次"),
                "duplicate_target",
            )
            .detail("field", store::json_string(&field)));
        }
        let Some(previous) = model.get(&field) else {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                format!("真实写入只改已有键；{field} 不存在"),
                "key_not_found",
            )
            .detail("field", store::json_string(&field)));
        };
        if previous == value {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                format!("{field} 的值已经是目标值，无需写入"),
                "no_op_change",
            )
            .detail("field", store::json_string(&field)));
        }
        model.insert(field.clone(), value.to_string());
        keys.push(field);
    }
    Ok((keys, model.to_bytes()))
}

fn map_edit_error(error: ioc_txn::edit::EditError) -> R5Failure {
    use ioc_txn::edit::EditError;
    let reason = match &error {
        EditError::Pending => "edit_pending",
        EditError::Diverged(_) => "edit_diverged",
        EditError::InvalidEdit => "edit_not_scalar",
        EditError::Lock(_) => "edit_lock",
        EditError::Io(_) => "edit_io",
        EditError::Artifact(_) => "edit_artifact",
        EditError::Journal(_) => "edit_journal",
        EditError::Atomic(_) => "edit_atomic",
        EditError::Json(_) => "edit_json",
    };
    R5Failure::new(
        Code::EConfNotConverged,
        format!("真实写入未完成：{error}"),
        reason,
    )
    .detail("stage", store::json_string("edit_commit"))
}

fn write_under_lock(
    guard: &ioc_txn::lock::LockGuard,
    path: &Path,
    bytes: &[u8],
    source_sha256: &str,
    workdir: &Path,
    args: &ApplyArgs,
    plan_id: &str,
    data: &Value,
    verified_write: bool,
    now: u64,
) -> Result<WrittenOutcome, R5Failure> {
    if verified_write {
        let (keys, after) = scalar_after(bytes, data)?;
        let edit = VerifiedEdit::new_many(bytes.to_vec(), after.clone(), &keys)
            .map_err(map_edit_error)?;
        let journal_id = match commit_edit(guard, path, &edit, now) {
            Ok(id) => id,
            Err(error) => {
                // A failure after the atomic replace leaves a pending marker;
                // reconcile it under the same lock instead of stranding the project.
                match ioc_txn::edit::recover(guard, path) {
                    Ok(ioc_txn::edit::Recovery::JournalConfirmed(id)) => id,
                    Ok(other) => return Err(map_edit_error(error).note(format!("recover={other:?}"))),
                    Err(recover) => {
                        return Err(map_edit_error(error)
                            .note(format!("recover failed: {recover}；保留 pending，需人工核对")))
                    }
                }
            }
        };
        let backup_id = ioc_txn::backup::backup_id_of(bytes);
        let storage = workdir.join(BACKUP_DIR_NAME);
        let backup_path = ioc_txn::backup::find_backup_by_id(&storage, &backup_id).ok().flatten();
        return Ok(WrittenOutcome::Committed(Committed {
            keys: keys.len(),
            journal_id: journal_id.as_str().to_string(),
            journal_path: storage.join(format!("{}.json", journal_id.as_str())),
            backup_id,
            backup_path,
            applied_sha256: ioc_core::sha256::sha256_hex(&after),
        }));
    }

    // 4.1 备份（按内容 sha 去重；已存在同内容备份则零写）。
    let backup = backup_source(path, bytes, source_sha256, workdir, now).map_err(|error| {
        R5Failure::new(
            Code::EPathNotFound,
            format!("写备份失败：{error}"),
            "backup_io",
        )
        .detail("stage", store::json_string("backup"))
        .detail(
            "backup_dir",
            store::json_string(&store::posix(&workdir.join(BACKUP_DIR_NAME))),
        )
    })?;

    // 4.2 回执（内容寻址；同 key 已存在则零写）。
    let receipts_dir = workdir.join(RECEIPT_DIR_NAME);
    let cache_key = source_sha256.to_string();
    let receipt_record = json!({
        "schema": "iocrs-receipt-v1",
        "receipt_sha256": source_sha256,
        "cache_key": cache_key,
        "tool": "apply_changes",
        "plan_id": plan_id,
        "ioc_path": store::posix(path),
        "source_sha256": source_sha256,
        "applied_sha256": source_sha256,
        "human_ack_id": args.human_ack_id,
        "created_at": now,
        "ttl_secs": PLAN_TTL_SECS,
        "note": "本批 apply 未改变目标字节（无 runner/patch 落地器）：回执证明这次写盘事务已登记，不是内容收敛证明",
    });
    let receipt = write_receipt(&receipts_dir, &cache_key, &receipt_record).map_err(|error| {
        R5Failure::new(
            Code::EPathNotFound,
            format!("写回执失败：{error}"),
            "receipt_io",
        )
        .detail("stage", store::json_string("receipt"))
        .detail(
            "receipts_dir",
            store::json_string(&store::posix(&receipts_dir)),
        )
    })?;
    Ok(WrittenOutcome::Registered(Written { backup, receipt }))
}

struct Written {
    backup: ioc_txn::backup::Backup,
    receipt: ioc_txn::backup::ReceiptWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreFreshness {
    /// `plans/` 下没有该 plan_id 的记录：以注入 plan 为准。
    Absent,
    /// 记录存在且仍新鲜（TTL 内）。
    Fresh { created_at: u64 },
    /// `plans/` 目录本身不存在。
    NoStore,
}

fn check_store_freshness(
    plans_dir: &Path,
    checked: &CheckedPlanPayload,
    time: TimeContext,
) -> Result<StoreFreshness, R5Failure> {
    let id = checked.id();
    let plan_id = id.as_str();
    match std::fs::symlink_metadata(plans_dir) {
        Ok(_) => {},
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StoreFreshness::NoStore);
        }
        Err(error) => return Err(R5Failure::new(
            Code::EPathForbidden,
            format!("plans/ 根不可用：{error}"),
            "plans_root_unusable",
        )),
    }
    let reader = PlanStoreRead::check_explicit_root(plans_dir).map_err(|error| {
        R5Failure::new(
            Code::EPathForbidden,
            format!("plans/ 根不可用：{error}"),
            "plans_root_unusable",
        )
    })?;
    match reader.get(id, time) {
        Ok(PlanReadOutcome::Missing) => Ok(StoreFreshness::Absent),
        Ok(PlanReadOutcome::Expired(expired)) => Err(R5Failure::new(
            Code::EConfPlanStale,
            format!(
                "plan 已过期（created_at={}，TTL={PLAN_TTL_SECS}s）：必须重新 plan",
                expired.created_at()
            ),
            "plan_expired",
        )
        .detail("plan_id", store::json_string(plan_id))
        .detail("created_at", json!(expired.created_at()))
        .detail("ttl_secs", json!(PLAN_TTL_SECS))),
        Ok(PlanReadOutcome::Found(record)) => {
            // plan_id binds the source snapshot and intent, not the whole payload.
            if record.payload().data() != checked.data() {
                return Err(R5Failure::new(
                    Code::EConfPlanStale,
                    "请求 plan 内容与同 ID 的存储记录不一致，必须使用原计划或重新 plan",
                    "plan_payload_mismatch",
                )
                .detail("plan_id", store::json_string(plan_id)));
            }
            Ok(StoreFreshness::Fresh { created_at: record.created_at() })
        }
        Err(error) => Err(R5Failure::new(
            Code::ECfgCorrupt,
            format!("plans/ 下的记录不可用：{error}"),
            "plan_record_corrupt",
        )
        .detail("plan_id", store::json_string(plan_id))),
    }
}

/// Windows apply and rollback must acquire the same project-wide lock.
pub(crate) fn acquire_edit_lock(project_root: &Path) -> Result<ioc_txn::lock::LockGuard, R5Failure> {
    let deadline = Instant::now() + LOCK_DEADLINE;
    acquire_lock(project_root, LOCK_WAIT, deadline).map_err(map_lock_error)
}

fn map_lock_error(error: LockError) -> R5Failure {
    match error {
        LockError::Busy { path } => R5Failure::new(
            Code::EIoSideeffectBusy,
            "工程锁被占：残留实例只报告、不自动杀；等锁 2 s 后放弃",
            "cubemx_busy",
        )
        .detail("lock_path", store::json_string(&store::posix(&path)))
        .detail("lock_wait_secs", json!(LOCK_WAIT.as_secs())),
        LockError::Io { path, source } if source.kind() == std::io::ErrorKind::Unsupported => {
            // `ioc-txn::lock` 的 OS 随机 token 只在 Windows x64 实测过；其它平台明确拒绝，
            // 不降级成「没有锁也能写」。
            R5Failure::new(
                Code::EEnvBackendUnavailable,
                format!("本平台没有可用的工程锁后端（{source}）；apply 拒绝在无锁状态下写盘"),
                "lock_backend_unsupported",
            )
            .detail("lock_path", store::json_string(&store::posix(&path)))
            .note("工程锁当前只有 Windows x64 实现（BCryptGenRandom token）；Linux/macOS 未验证")
        }
        LockError::Io { path, source } => R5Failure::new(
            Code::EPathNotFound,
            format!("取锁 IO 失败：{source}"),
            "lock_io",
        )
        .detail("lock_path", store::json_string(&store::posix(&path))),
    }
}

#[allow(clippy::too_many_arguments)]
fn committed_envelope(
    written: Committed,
    args: &ApplyArgs,
    plan_id: &str,
    posix_path: &str,
    source_sha256: &str,
    lock_path: &str,
    release_note: &str,
    freshness: &StoreFreshness,
    started: Instant,
) -> Envelope {
    let backup_path = written.backup_path.as_ref().map(|path| store::posix(path));
    let journal_path = store::posix(&written.journal_path);
    Envelope::from_code_issues(Code::Ok, Vec::<Issue>::new(), Tool::ApplyChanges)
        .with_message(format!(
            "apply_changes：已完成 {} 个标量替换（{}），备份与 journal 已落盘",
            written.keys, written.applied_sha256
        ))
        .with_elapsed_s(started.elapsed().as_secs_f64())
        .with_launches(0)
        .with_detail("state", store::json_string("committed_confirmed"))
        .with_detail("committed", json!(true))
        .with_detail("content_changed", json!(true))
        .with_detail("plan_id", store::json_string(plan_id))
        .with_detail("ioc_path", store::json_string(posix_path))
        .with_detail("expected_sha256", store::json_string(&args.expected_sha256))
        .with_detail("source_sha256", store::json_string(source_sha256))
        .with_detail("applied_sha256", store::json_string(&written.applied_sha256))
        .with_detail("backup_id", store::json_string(&written.backup_id))
        .with_detail("backup_path", backup_path.as_ref().map_or(Value::Null, |path| store::json_string(path)))
        .with_detail("backup_created", json!(written.backup_path.is_some()))
        .with_detail("journal_id", store::json_string(&written.journal_id))
        .with_detail("journal_path", store::json_string(&journal_path))
        .with_detail("lock_path", store::json_string(lock_path))
        .with_detail("lock_release", store::json_string(release_note))
        .with_detail(
            "plan_store",
            match freshness {
                StoreFreshness::Absent => json!({"state": "absent"}),
                StoreFreshness::NoStore => json!({"state": "no_store"}),
                StoreFreshness::Fresh { created_at } => {
                    json!({"state": "fresh", "created_at": created_at})
                }
            },
        )
        .with_artifacts(
            written
                .backup_path
                .iter()
                .cloned()
                .chain(std::iter::once(written.journal_path.clone()))
                .collect(),
        )
        .with_note(
            "写盘顺序：论域断言 → plan/sha 校验 → 工程锁 → 备份 → 原子替换 → journal 确认；             receipt=null（首版真实写入未生成回执）",
        )
        .with_note(
            "首版只执行已有键的字符串标量替换；runner 未启动，列出的 backup/journal 是本次落盘证据",
        )
        .with_note(if written.backup_path.is_some() {
            "备份已按原字节落盘"
        } else {
            "提交成功但备份反查失败：写入已发生；journal 仍在，回滚前需人工核对"
        })
}

fn success_envelope(
    written: WrittenOutcome,
    args: &ApplyArgs,
    plan_id: &str,
    posix_path: &str,
    source_sha256: &str,
    lock_path: &str,
    release_note: &str,
    freshness: &StoreFreshness,
    started: Instant,
) -> Envelope {
    let written = match written {
        WrittenOutcome::Committed(committed) => {
            return committed_envelope(
                committed, args, plan_id, posix_path, source_sha256, lock_path, release_note,
                freshness, started,
            );
        }
        WrittenOutcome::Registered(written) => written,
    };
    let backup_path = store::posix(&written.backup.path);
    let receipt_path = store::posix(&written.receipt.path);
    // 本批只登记事务：目标字节不改变，因此给 OK_NOOP（不是 OK），并在 message/notes 明写。
    let message = format!(
        "apply_changes：写盘事务已登记（backup + receipt）；目标 .ioc 字节未改变\
         ——本批未接入变更落地器，返回 OK_NOOP 而不是 OK，避免被读成「变更已应用」"
    );
    let mut files: Vec<PathBuf> = Vec::new();
    if written.backup.created {
        files.push(written.backup.path.clone());
    }
    if written.receipt.created {
        files.push(written.receipt.path.clone());
    }
    let mut envelope = Envelope::from_code_issues(
        Code::OkNoop,
        Vec::<Issue>::new(),
        Tool::ApplyChanges,
    )
    .with_message(message)
    .with_elapsed_s(started.elapsed().as_secs_f64())
    .with_launches(0)
    .with_detail("state", store::json_string("registered_no_content_change"))
    .with_detail("committed", json!(false))
    .with_detail("content_changed", json!(false))
    .with_detail("plan_id", store::json_string(plan_id))
    .with_detail("ioc_path", store::json_string(posix_path))
    .with_detail("expected_sha256", store::json_string(&args.expected_sha256))
    .with_detail("applied_sha256", store::json_string(source_sha256))
    .with_detail("backup_id", store::json_string(&source_sha256[..12]))
    .with_detail("backup_path", store::json_string(&backup_path))
    .with_detail("backup_created", json!(written.backup.created))
    .with_detail("receipt_sha256", store::json_string(source_sha256))
    .with_detail("receipt_key", store::json_string(source_sha256))
    .with_detail("receipt_path", store::json_string(&receipt_path))
    .with_detail("receipt_created", json!(written.receipt.created))
    .with_detail("journal_id", Value::Null)
    .with_detail("lock_path", store::json_string(lock_path))
    .with_detail("lock_release", store::json_string(release_note))
    .with_detail(
        "plan_store",
        match freshness {
            StoreFreshness::Absent => json!({"state": "absent"}),
            StoreFreshness::NoStore => json!({"state": "no_store"}),
            StoreFreshness::Fresh { created_at } => {
                json!({"state": "fresh", "created_at": created_at})
            }
        },
    )
    .with_artifacts(files)
    .with_receipt(Receipt {
        receipt_sha256: source_sha256.to_string(),
        cache_key: source_sha256.to_string(),
    })
    .with_note(
        "写盘顺序：论域断言（取锁前）→ plan/sha 校验 → 工程锁 → 备份 → 回执；\
         目标 .ioc 未重写，未产生 journal（原语未接入）",
    )
    .with_note(
        "本批边界：plan 的 changes 不落地（CubeMX runner / .ioc 写入器留后续批次）；\
         回执证明事务登记，不是内容收敛；G5c #4 patch 落地未完成",
    )
    .with_note(
        "cache_key 退化为结果字节的内容地址：本批没有 CubeMX/ruleset 版本输入，\
         接入 manifest 版本后按 ioc_txn::addr::receipt_cache_key 替换",
    );
    if !written.backup.created || !written.receipt.created {
        envelope = envelope.with_note(
            "幂等：本工程已有同内容备份/同 key 回执，本次零写（第二次 apply 不新增任何文件）",
        );
    }
    envelope
}

fn is_lower_hex_64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r5_test_support as support;
    use ioc_txn::plan::{CheckedPlanPayload, PlanRecord, TimeContext};

    fn services(root: &Path) -> Services {
        Services::offline(vec![root.to_path_buf()])
    }

    fn apply_args(ioc: &Path, plan: Value, sha: &str, ack: &str) -> Value {
        json!({
            "ioc_path": ioc.to_string_lossy(),
            "plan": plan,
            "human_ack_id": ack,
            "expected_sha256": sha,
        })
    }

    fn plan_for(ioc: &Path, changes: &Value) -> (Value, String) {
        let bytes = std::fs::read(ioc).expect("read ioc");
        let sha = ioc_core::sha256::sha256_hex(&bytes);
        (support::plan_payload(ioc, &sha, changes), sha)
    }

    fn noncanonical_samples() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            (
                "comment_in_middle",
                b"#ioc.rs properties\r\nMcu.Name=STM32G474VETx\r\n# a comment\r\nMcu.IPNb=0\r\n".to_vec(),
            ),
            ("no_header_at_all", b"Mcu.Name=STM32G474VETx\r\n".to_vec()),
            ("empty_file", Vec::new()),
            (
                "mixed_eol",
                b"#ioc.rs properties\r\nMcu.Name=STM32G474VETx\nMcu.IPNb=0\r\n".to_vec(),
            ),
            (
                "duplicate_key",
                b"#ioc.rs properties\r\nMcu.Name=A\r\nMcu.Name=B\r\n".to_vec(),
            ),
        ]
    }

    fn assert_rejected_by_domain(name: &str, bytes: &[u8]) {
        let parsed = IocFile::parse(bytes, Parser::Strict);
        let rejected = match parsed {
            Err(_) => true,
            Ok(file) => file.to_bytes() != bytes,
        };
        assert!(rejected, "样本 {name} 必须落在论域之外");
    }

    fn scalar_bytes() -> Vec<u8> {
        b"#ioc.rs properties\r\nMcu.IPNb=0\r\nMcu.Name=STM32G474VETx\r\nMcu.PinsNb=0\r\nTIM6.Prescaler=4\r\n".to_vec()
    }

    fn scalar_failure(data: Value) -> Value {
        scalar_after(&scalar_bytes(), &data)
            .expect_err("must reject")
            .into_envelope(Tool::ApplyChanges)
            .to_json()
    }

    #[test]
    fn single_scalar_slice_accepts_one_existing_key() {
        let data = json!({"changes_echo": [{"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":"5"}]});
        let (keys, after) = scalar_after(&scalar_bytes(), &data).unwrap();
        assert_eq!(keys, ["TIM6.Prescaler"]);
        assert_eq!(
            String::from_utf8(after).unwrap(),
            String::from_utf8(scalar_bytes()).unwrap().replace("TIM6.Prescaler=4", "TIM6.Prescaler=5")
        );
    }

    #[test]
    fn single_scalar_slice_rejects_unsupported_shapes() {
        let cases = [
            (
                "duplicate",
                json!({"changes_echo": [
                    {"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":"5"},
                    {"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":"6"}
                ]}),
                "duplicate_target",
            ),
            (
                "kind",
                json!({"changes_echo": [{"kind":"pin","pin":"PA9","signal":"GPIO_Output"}]}),
                "unsupported_change_kind",
            ),
            (
                "table_a",
                json!({"changes_echo": [{"kind":"ip_param","ip":"Mcu","param":"IPNb","value":"1"}]}),
                "forbidden_field",
            ),
            (
                "table_b",
                json!({"changes_echo": [{"kind":"ip_param","ip":"QaProbeIp","param":"master","value":"1"}]}),
                "unverified_write_blocked",
            ),
            (
                "missing_key",
                json!({"changes_echo": [{"kind":"ip_param","ip":"QaIp","param":"Prescaler","value":"5"}]}),
                "key_not_found",
            ),
            (
                "same_value",
                json!({"changes_echo": [{"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":"4"}]}),
                "no_op_change",
            ),
            (
                "non_string",
                json!({"changes_echo": [{"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":5}]}),
                "bad_value",
            ),
        ];
        for (name, data, reason) in cases {
            let json = scalar_failure(data);
            let code = if name == "non_string" { "E_ARG_BAD_TYPE" } else { "E_ARG_BAD_VALUE" };
            assert_eq!(json["code"], json!(code), "{name}: {json}");
            assert_eq!(json["details"]["reason"], json!(reason), "{name}: {json}");
        }
    }

    #[test]
    fn verified_write_commits_one_scalar_and_rollback_restores_it() {
        let root = support::temp_project("apply-scalar-commit");
        let ioc = root.join("a.ioc");
        let mut file = IocFile::new();
        file.insert("Mcu.IPNb".into(), "0".into());
        file.insert("Mcu.Name".into(), "STM32G474VETx".into());
        file.insert("Mcu.PinsNb".into(), "0".into());
        file.insert("TIM6.Prescaler".into(), "4".into());
        let before = file.to_bytes();
        std::fs::write(&ioc, &before).unwrap();
        let changes = json!([{"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":"5"}]);
        let (plan, sha) = plan_for(&ioc, &changes);
        let mut svc = services(&root);
        svc.apply_verified_write = true;
        let original_tree = support::snapshot(&root);
        let json = apply_changes(&svc, &apply_args(&ioc, plan, &sha, "ack-write")).to_json();
        // These positive transaction assertions require the existing verified
        // Windows x64 lock backend. On other targets, verify safe refusal of
        // this same otherwise valid edit rather than expecting a write.
        if !cfg!(all(windows, target_arch = "x86_64")) {
            assert_eq!(json["code"], "E_ENV_BACKEND_UNAVAILABLE", "{json}");
            assert_eq!(json["details"]["reason"], "lock_backend_unsupported");
            assert_eq!(json["launches"], 0);
            assert_eq!(std::fs::read(&ioc).unwrap(), before);
            assert_eq!(support::snapshot(&root), original_tree);
            std::fs::remove_dir_all(&root).unwrap();
            return;
        }
        assert_eq!(json["code"], "OK", "{json}");
        assert_eq!(json["details"]["state"], "committed_confirmed", "{json}");
        assert_eq!(json["details"]["committed"], json!(true));
        let after = std::fs::read(&ioc).unwrap();
        assert_eq!(
            String::from_utf8(after.clone()).unwrap(),
            String::from_utf8(before.clone()).unwrap().replace("TIM6.Prescaler=4", "TIM6.Prescaler=5")
        );
        assert_eq!(json["details"]["applied_sha256"], json!(ioc_core::sha256::sha256_hex(&after)));
        let journal = root.join(".iocmcp/.iocbak").join(format!("{}.json", json["details"]["journal_id"].as_str().unwrap()));
        assert!(journal.is_file(), "{journal:?}");
        let backup_id = json["details"]["backup_id"].as_str().unwrap().to_string();
        let rolled = crate::rollback::rollback_ioc(
            &svc,
            &json!({"ioc_path": ioc.to_string_lossy(), "backup_id": backup_id}),
        )
        .to_json();
        assert_eq!(rolled["code"], "OK", "{rolled}");
        assert_eq!(std::fs::read(&ioc).unwrap(), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verified_write_commits_multiple_scalars_in_one_transaction() {
        let root = support::temp_project("apply-multi-scalar");
        let ioc = root.join("a.ioc");
        let mut file = IocFile::new();
        file.insert("Mcu.IPNb".into(), "0".into());
        file.insert("Mcu.Name".into(), "STM32G474VETx".into());
        file.insert("Mcu.PinsNb".into(), "0".into());
        file.insert("TIM6.PeriodNoDither".into(), "84".into());
        file.insert("TIM6.Prescaler".into(), "4".into());
        let before = file.to_bytes();
        std::fs::write(&ioc, &before).unwrap();
        let changes = json!([
            {"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":"5"},
            {"kind":"ip_param","ip":"TIM6","param":"PeriodNoDither","value":"85"}
        ]);
        let (plan, sha) = plan_for(&ioc, &changes);
        let mut svc = services(&root);
        svc.apply_verified_write = true;
        let original_tree = support::snapshot(&root);
        let json = apply_changes(&svc, &apply_args(&ioc, plan, &sha, "ack-multi")).to_json();
        // These positive transaction assertions require the existing verified
        // Windows x64 lock backend. On other targets, verify safe refusal of
        // this same otherwise valid edit rather than expecting a write.
        if !cfg!(all(windows, target_arch = "x86_64")) {
            assert_eq!(json["code"], "E_ENV_BACKEND_UNAVAILABLE", "{json}");
            assert_eq!(json["details"]["reason"], "lock_backend_unsupported");
            assert_eq!(json["launches"], 0);
            assert_eq!(std::fs::read(&ioc).unwrap(), before);
            assert_eq!(support::snapshot(&root), original_tree);
            std::fs::remove_dir_all(&root).unwrap();
            return;
        }
        assert_eq!(json["code"], "OK", "{json}");
        let after = std::fs::read(&ioc).unwrap();
        assert_eq!(
            String::from_utf8(after).unwrap(),
            String::from_utf8(before.clone()).unwrap()
                .replace("TIM6.Prescaler=4", "TIM6.Prescaler=5")
                .replace("TIM6.PeriodNoDither=84", "TIM6.PeriodNoDither=85")
        );
        let journal_path = root.join(".iocmcp/.iocbak").join(format!("{}.json", json["details"]["journal_id"].as_str().unwrap()));
        let journal = serde_json::from_slice::<Value>(&std::fs::read(&journal_path).unwrap()).unwrap();
        assert_eq!(journal["changes"].as_array().unwrap().len(), 2, "{journal}");
        let backup_id = json["details"]["backup_id"].as_str().unwrap().to_string();
        let rolled = crate::rollback::rollback_ioc(
            &svc,
            &json!({"ioc_path": ioc.to_string_lossy(), "backup_id": backup_id}),
        )
        .to_json();
        assert_eq!(rolled["code"], "OK", "{rolled}");
        assert_eq!(std::fs::read(&ioc).unwrap(), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn five_noncanonical_samples_are_rejected_before_any_write() {
        let changes = support::sample_changes();
        for (name, sample) in noncanonical_samples() {
            assert_rejected_by_domain(name, &sample);
            let root = support::temp_project(&format!("apply-domain-{name}"));
            let ioc = root.join("a.ioc");
            std::fs::write(&ioc, &sample).unwrap();
            let bytes = std::fs::read(&ioc).unwrap();
            let sha = ioc_core::sha256::sha256_hex(&bytes);
            let plan = support::plan_payload(&ioc, &sha, &changes);
            let before = support::snapshot(&root);
            let json = apply_changes(
                &services(&root),
                &apply_args(&ioc, plan, &sha, "ack-1"),
            )
            .to_json();
            assert_eq!(json.as_object().unwrap().len(), 16, "{name}: 必须 16 键");
            assert_eq!(json["ok"], json!(false), "{name}");
            assert_eq!(json["code"], json!("E_CFG_CORRUPT"), "{name}: {json}");
            assert_eq!(json["details"]["stage"], json!("domain"), "{name}");
            assert_eq!(json["launches"], json!(0), "{name}");
            assert_eq!(
                support::snapshot(&root),
                before,
                "{name}: 零落盘（不得创建 .iocmcp/backup/receipt）"
            );
            assert_eq!(std::fs::read(&ioc).unwrap(), sample, "{name}: 目标字节不变");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn domain_assertion_precedes_lock_and_plan_checks() {
        // 锁被占 + 非规范字节 + wrong sha：必须报论域拒绝（说明断言在取锁与 sha 校验之前）。
        let root = support::temp_project("apply-domain-order");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let lock_dir = root.join(".iocmcp");
        std::fs::create_dir_all(&lock_dir).unwrap();
        std::fs::write(lock_dir.join("cubemx.lock"), b"{}").unwrap();
        std::fs::write(&ioc, b"Mcu.Name=STM32G474VETx\r\n").unwrap();
        let json = apply_changes(
            &services(&root),
            &apply_args(&ioc, plan, &"0".repeat(64), "ack-order"),
        )
        .to_json();
        assert_eq!(json["code"], json!("E_CFG_CORRUPT"), "{json}");
        assert_eq!(json["details"]["stage"], json!("domain"));
        assert_ne!(json["code"], json!("E_IO_SIDEEFFECT_BUSY"));
        let _ = std::fs::remove_dir_all(&root);
        let _ = sha;
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn happy_path_writes_backup_and_receipt_then_second_call_is_zero_write() {
        let root = support::temp_project("apply-idempotent");
        let ioc = root.join("a.ioc");
        let original = support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let services = services(&root);
        let args = apply_args(&ioc, plan, &sha, "ack-1");

        let first = apply_changes(&services, &args).to_json();
        assert_eq!(first.as_object().unwrap().len(), 16, "{first}");
        assert_eq!(first["ok"], json!(true), "{first}");
        assert_eq!(first["code"], json!("OK_NOOP"), "本批不落地变更 ⇒ 无动作语义");
        assert_eq!(first["judgement"], json!("pass"));
        assert_eq!(first["launches"], json!(0));
        assert_eq!(first["details"]["content_changed"], json!(false));
        assert_eq!(first["details"]["committed"], json!(false));
        assert_eq!(first["details"]["journal_id"], json!(null));
        assert_eq!(first["details"]["backup_created"], json!(true));
        assert_eq!(first["details"]["receipt_created"], json!(true));
        assert_eq!(first["details"]["plan_store"]["state"], json!("no_store"));
        let backup_path = first["details"]["backup_path"].as_str().unwrap().to_string();
        let receipt_path = first["details"]["receipt_path"].as_str().unwrap().to_string();
        assert_eq!(
            std::fs::read(Path::new(&backup_path)).unwrap(),
            original,
            "备份必须是源字节"
        );
        let receipt: Value =
            serde_json::from_slice(&std::fs::read(Path::new(&receipt_path)).unwrap()).unwrap();
        assert_eq!(receipt["schema"], json!("iocrs-receipt-v1"));
        assert_eq!(receipt["human_ack_id"], json!("ack-1"));
        assert_eq!(receipt["applied_sha256"], json!(sha));
        assert_eq!(first["receipt"]["receipt_sha256"], json!(sha));
        assert_eq!(first["receipt"]["cache_key"], json!(sha));
        let artifacts: Vec<&str> = first["artifacts"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert_eq!(artifacts.len(), 2, "首次写备份 + 回执：{artifacts:?}");
        assert_eq!(std::fs::read(&ioc).unwrap(), original, "目标 .ioc 字节不变");

        let before = support::snapshot(&root);
        let second = apply_changes(&services, &args).to_json();
        assert_eq!(second["ok"], json!(true), "{second}");
        assert_eq!(second["code"], json!("OK_NOOP"));
        assert_eq!(second["details"]["backup_created"], json!(false));
        assert_eq!(second["details"]["receipt_created"], json!(false));
        assert_eq!(second["artifacts"]["files"], json!([]), "第二次零写");
        assert_eq!(second["details"]["backup_path"], json!(backup_path));
        assert_eq!(second["details"]["receipt_path"], json!(receipt_path));
        assert_eq!(support::snapshot(&root), before, "第二次 apply 不得新增/改动任何文件");
        assert_eq!(std::fs::read(&ioc).unwrap(), original);
        let notes = second["notes"].to_string();
        assert!(notes.contains("幂等"), "{notes}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_or_empty_human_ack_is_conf_required_and_zero_write() {
        let root = support::temp_project("apply-ack");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let services = services(&root);
        let before = support::snapshot(&root);
        for args in [
            json!({"ioc_path": ioc.to_string_lossy(), "plan": plan, "expected_sha256": sha}),
            json!({"ioc_path": ioc.to_string_lossy(), "plan": plan, "human_ack_id": "", "expected_sha256": sha}),
            json!({"ioc_path": ioc.to_string_lossy(), "plan": plan, "human_ack_id": "   ", "expected_sha256": sha}),
        ] {
            let json = apply_changes(&services, &args).to_json();
            assert_eq!(json["code"], json!("E_CONF_REQUIRED"), "{json}");
            assert_eq!(json.as_object().unwrap().len(), 16);
            let reason = json["details"]["reason"].as_str().unwrap_or_default();
            assert!(
                reason == "missing_human_ack" || reason == "empty_human_ack",
                "{reason}"
            );
            assert_eq!(json["launches"], json!(0));
            assert_eq!(json["ok"], json!(false));
        }
        assert_eq!(support::snapshot(&root), before, "C3 拒绝必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_or_tampered_plan_is_plan_stale_and_zero_write() {
        let root = support::temp_project("apply-stale");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let other = root.join("b.ioc");
        support::write_canonical_ioc(&other);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let services = services(&root);
        let before = support::snapshot(&root);

        let wrong_sha = apply_changes(
            &services,
            &apply_args(&ioc, plan.clone(), &"0".repeat(64), "ack"),
        )
        .to_json();
        assert_eq!(wrong_sha["code"], json!("E_CONF_PLAN_STALE"));
        assert_eq!(wrong_sha["details"]["reason"], json!("source_drift"));

        let mut tampered = plan.clone();
        tampered["plan_id"] = json!("000000000000");
        let tampered_envelope =
            apply_changes(&services, &apply_args(&ioc, tampered, &sha, "ack")).to_json();
        assert_eq!(tampered_envelope["code"], json!("E_CONF_PLAN_STALE"));
        assert_eq!(tampered_envelope["details"]["reason"], json!("plan_invalid"));

        let other_plan = support::plan_payload(&other, &sha, &support::sample_changes());
        let mismatched =
            apply_changes(&services, &apply_args(&ioc, other_plan, &sha, "ack")).to_json();
        assert_eq!(mismatched["code"], json!("E_CONF_PLAN_STALE"));
        assert_eq!(mismatched["details"]["reason"], json!("plan_path_mismatch"));

        assert_eq!(support::snapshot(&root), before, "plan 失效必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn apply_requires_the_published_plan_payload_not_just_its_id() {
        let root = support::temp_project("apply-plan-consistency");
        let ioc = root.join("a.ioc");
        let bytes = support::write_canonical_ioc(&ioc);
        let sha = ioc_core::sha256::sha256_hex(&bytes);
        let services = services(&root);
        let published = services.dispatch(Tool::PlanChanges, json!({
            "ioc_path": ioc.to_string_lossy(),
            "changes": support::sample_changes(),
        })).to_json();
        assert_eq!(published["code"], "OK", "{published}");
        let plan = &published["data"]["plan"];
        let mut inconsistent = plan.clone();
        inconsistent["notes"] = json!(["edited after publication"]);
        let checked = CheckedPlanPayload::validate_data(inconsistent.clone()).unwrap();
        assert_eq!(checked.id().as_str(), plan["plan_id"].as_str().unwrap());
        let before = support::snapshot(&root);
        let result = apply_changes(&services, &apply_args(&ioc, inconsistent, &sha, "ack")).to_json();
        assert_eq!(result["code"], "E_CONF_PLAN_STALE", "{result}");
        assert_eq!(result["details"]["reason"], "plan_payload_mismatch");
        assert_eq!(result["launches"], 0);
        assert_eq!(support::snapshot(&root), before);

        let result = apply_changes(&services, &apply_args(&ioc, plan.clone(), &sha, "ack")).to_json();
        assert_eq!(result["code"], "OK_NOOP", "{result}");
        assert_eq!(result["details"]["plan_store"]["state"], "fresh");
        assert_eq!(std::fs::read(&ioc).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn apply_does_not_fall_back_to_inline_if_a_published_record_moves() {
        let root = support::temp_project("apply-plan-store-recheck");
        let ioc = root.join("a.ioc");
        let bytes = support::write_canonical_ioc(&ioc);
        let sha = ioc_core::sha256::sha256_hex(&bytes);
        let services = services(&root);
        let published = services.dispatch(Tool::PlanChanges, json!({
            "ioc_path": ioc.to_string_lossy(),
            "changes": support::sample_changes(),
        })).to_json();
        assert_eq!(published["code"], "OK", "{published}");
        let plan = published["data"]["plan"].clone();
        let path = PathBuf::from(published["data"]["store"]["path"].as_str().unwrap());
        let moved = path.with_extension("saved");
        let record = std::fs::read(&path).unwrap();
        let args = ApplyArgs::from_json(&apply_args(&ioc, plan, &sha, "ack")).unwrap();
        let mut expected = support::snapshot(&root);
        let from = store::posix(path.strip_prefix(&root).unwrap());
        let to = store::posix(moved.strip_prefix(&root).unwrap());
        expected.iter_mut().find(|(name, _)| *name == from).unwrap().0 = to;
        expected.sort();
        let result = apply_inner(&services, &args, Instant::now(), || {
            std::fs::rename(&path, &moved).unwrap();
        });
        let Err(failure) = result else { panic!("disappearing record accepted") };
        let result = failure.into_envelope(Tool::ApplyChanges).to_json();
        assert_eq!(result["code"], "E_CONF_PLAN_STALE", "{result}");
        assert_eq!(result["details"]["reason"], "plan_store_changed");
        assert_eq!(result["launches"], 0);
        assert_eq!(std::fs::read(moved).unwrap(), record);
        assert_eq!(support::snapshot(&root), expected);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_does_not_treat_a_file_at_plans_root_as_absent_store() {
        let root = support::temp_project("apply-plan-root-file");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let workdir = root.join(".iocmcp");
        std::fs::create_dir(&workdir).unwrap();
        std::fs::write(workdir.join("plans"), b"occupied").unwrap();
        let before = support::snapshot(&root);
        let result = apply_changes(&services(&root), &apply_args(&ioc, plan, &sha, "ack")).to_json();
        assert_eq!(result["code"], "E_PATH_FORBIDDEN", "{result}");
        assert_eq!(result["details"]["reason"], "plans_root_unusable");
        assert_eq!(support::snapshot(&root), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expired_store_plan_is_rejected_even_with_inline_plan() {
        let root = support::temp_project("apply-expired");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let changes = support::sample_changes();
        let (plan, sha) = plan_for(&ioc, &changes);
        // 种一条过期记录（同一 plan_id / 同一 payload）。
        let plan_id = plan["plan_id"].as_str().unwrap().to_string();
        let checked = CheckedPlanPayload::validate_data(plan.clone()).unwrap();
        let old = now_secs() - PLAN_TTL_SECS - 500;
        let record = PlanRecord::new(
            checked,
            TimeContext {
                now: old,
                last_observed: None,
            },
        )
        .unwrap();
        let plans = root.join(".iocmcp").join("plans");
        std::fs::create_dir_all(&plans).unwrap();
        std::fs::write(plans.join(format!("{plan_id}.json")), record.encode().unwrap()).unwrap();
        let before = support::snapshot(&root);
        let ttl_edge = old + PLAN_TTL_SECS;
        assert_eq!(check_store_freshness(&plans, record.payload(), TimeContext {
            now: ttl_edge - 1, last_observed: None,
        }).unwrap(), StoreFreshness::Fresh { created_at: old });
        let edge = check_store_freshness(&plans, record.payload(), TimeContext {
            now: ttl_edge, last_observed: Some(ttl_edge - 1),
        }).unwrap_err();
        assert_eq!(edge.into_envelope(Tool::ApplyChanges).to_json()["details"]["reason"], "plan_expired");
        let json = apply_changes(
            &services(&root),
            &apply_args(&ioc, plan, &sha, "ack-expired"),
        )
        .to_json();
        assert_eq!(json["code"], json!("E_CONF_PLAN_STALE"), "{json}");
        assert_eq!(json["details"]["reason"], json!("plan_expired"));
        assert_eq!(support::snapshot(&root), before, "过期拒绝必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn source_changed_before_lock_cannot_produce_stale_artifacts() {
        let root = support::temp_project("apply-source-recheck");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let original = std::fs::read(&ioc).unwrap();
        let mut edited = IocFile::parse(&original, Parser::Strict).unwrap();
        edited.insert("Mcu.Name".to_owned(), "STM32G431CBTx".to_owned());
        let edited = edited.to_bytes();
        assert_ne!(edited, original);
        let workdir = root.join(".iocmcp");
        std::fs::create_dir(&workdir).unwrap();
        let mut expected_tree = support::snapshot(&root);
        expected_tree.iter_mut().find(|(name, _)| name == "a.ioc").unwrap().1 =
            ioc_core::sha256::sha256_hex(&edited);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let args = ApplyArgs::from_json(&apply_args(&ioc, plan, &sha, "ack-recheck"))
            .unwrap();
        // Deterministically model a save between the preflight and project lock.
        let result = apply_inner(&services(&root), &args, Instant::now(), || {
            std::fs::write(&ioc, &edited).unwrap();
        });
        let envelope = match result {
            Ok(envelope) => envelope,
            Err(failure) => failure.into_envelope(Tool::ApplyChanges),
        };
        let json = envelope.to_json();
        assert_eq!(json["code"], json!("E_CONF_PLAN_STALE"), "{json}");
        assert_eq!(json["details"]["reason"], json!("source_drift"));
        assert_eq!(json["details"]["expected_sha256"], json!(sha));
        assert_eq!(json["details"]["actual_sha256"], json!(ioc_core::sha256::sha256_hex(&edited)));
        assert_eq!(json["launches"], 0);
        assert_eq!(std::fs::read(&ioc).unwrap(), edited);
        assert_eq!(support::snapshot(&root), expected_tree);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn source_renamed_before_lock_releases_lock_without_artifacts() {
        let root = support::temp_project("apply-source-absent");
        let ioc = root.join("a.ioc");
        let original = support::write_canonical_ioc(&ioc);
        let moved = root.join("saved.ioc");
        std::fs::create_dir(root.join(".iocmcp")).unwrap();
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let args = ApplyArgs::from_json(&apply_args(&ioc, plan, &sha, "ack-absent")).unwrap();
        let result = apply_inner(&services(&root), &args, Instant::now(), || {
            std::fs::rename(&ioc, &moved).unwrap();
        });
        let Err(failure) = result else { panic!("absent source accepted") };
        let json = failure.into_envelope(Tool::ApplyChanges).to_json();
        assert_eq!(json["code"], json!("E_PATH_NOT_FOUND"), "{json}");
        assert_eq!(json["details"]["reason"], json!("input_metadata"));
        assert_eq!(json["launches"], 0);
        assert_eq!(std::fs::read(moved).unwrap(), original);
        assert_eq!(support::snapshot(&root), vec![
            (".iocmcp/".to_owned(), String::new()),
            ("saved.ioc".to_owned(), sha),
        ]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dispatch_apply_refuses_any_pending_leaf_without_registering() {
        let root = support::temp_project("apply-pending");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let args = apply_args(&ioc, plan, &sha, "ack-pending");
        let services = services(&root);
        let workdir = root.join(".iocmcp");
        std::fs::create_dir(&workdir).unwrap();
        let pending = workdir.join("r5-edit.pending.json");
        for directory in [false, true] {
            if directory {
                std::fs::remove_file(&pending).unwrap();
                std::fs::create_dir(&pending).unwrap();
            } else {
                std::fs::write(&pending, b"{ malformed JSON").unwrap();
            }
            let before = support::snapshot(&root);
            let result = services.dispatch(Tool::ApplyChanges, args.clone()).to_json();
            assert_eq!(result["code"], "E_CONF_NOT_CONVERGED", "{result}");
            assert_eq!(result["details"]["reason"], "private_edit_pending");
            assert_eq!(result["details"]["stage"], "preflight");
            assert_eq!(result["details"]["committed"], false);
            assert_eq!(result["launches"], 0);
            assert_eq!(support::snapshot(&root), before);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn apply_rechecks_pending_after_acquiring_project_lock() {
        let root = support::temp_project("apply-pending-recheck");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let args = ApplyArgs::from_json(&apply_args(&ioc, plan, &sha, "ack-pending")).unwrap();
        let workdir = root.join(".iocmcp");
        std::fs::create_dir(&workdir).unwrap();
        let mut before = Vec::new();
        let result = apply_inner(&services(&root), &args, Instant::now(), || {
            std::fs::write(workdir.join("r5-edit.pending.json"), b"{ malformed JSON").unwrap();
            before = support::snapshot(&root);
        });
        let Err(failure) = result else { panic!("late pending edit was ignored") };
        let result = failure.into_envelope(Tool::ApplyChanges).to_json();
        assert_eq!(result["code"], "E_CONF_NOT_CONVERGED", "{result}");
        assert_eq!(result["details"]["reason"], "private_edit_pending");
        assert_eq!(result["details"]["stage"], "locked_recheck");
        assert_eq!(support::snapshot(&root), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn busy_project_lock_is_sideeffect_busy_and_zero_write() {
        let root = support::temp_project("apply-lock");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let lock_dir = root.join(".iocmcp");
        std::fs::create_dir_all(&lock_dir).unwrap();
        std::fs::write(lock_dir.join("cubemx.lock"), b"{}").unwrap();
        let before = support::snapshot(&root);
        let json = apply_changes(
            &services(&root),
            &apply_args(&ioc, plan, &sha, "ack-lock"),
        )
        .to_json();
        assert_eq!(json["code"], json!("E_IO_SIDEEFFECT_BUSY"), "{json}");
        assert_eq!(json["details"]["reason"], json!("cubemx_busy"));
        assert_eq!(json["retryable"], json!(true), "busy is retryable");
        assert_eq!(json["launches"], json!(0));
        assert_eq!(support::snapshot(&root), before, "锁忙拒绝必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_rejects_paths_outside_allowed_roots_and_bad_arguments() {
        let root = support::temp_project("apply-args");
        let outside = support::temp_project("apply-args-elsewhere");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let services_outside = Services::offline(vec![outside.clone()]);
        let json = apply_changes(
            &services_outside,
            &apply_args(&ioc, plan.clone(), &sha, "ack"),
        )
        .to_json();
        assert_eq!(json["code"], json!("E_PATH_FORBIDDEN"));
        assert_eq!(json["details"]["reason"], json!("path_forbidden"));

        let services = services(&root);
        let bad_sha = apply_changes(
            &services,
            &apply_args(&ioc, plan.clone(), "not-a-sha", "ack"),
        )
        .to_json();
        assert_eq!(bad_sha["code"], json!("E_ARG_BAD_VALUE"));
        assert_eq!(bad_sha["details"]["reason"], json!("bad_value"));

        let unknown = apply_changes(
            &services,
            &json!({
                "ioc_path": ioc.to_string_lossy(),
                "plan": plan,
                "human_ack_id": "ack",
                "expected_sha256": sha,
                "target_sha256": "x",
            }),
        )
        .to_json();
        assert_eq!(unknown["code"], json!("E_ARG_UNKNOWN_PARAM"));

        let missing_plan = apply_changes(
            &services,
            &json!({
                "ioc_path": ioc.to_string_lossy(),
                "human_ack_id": "ack",
                "expected_sha256": sha,
            }),
        )
        .to_json();
        assert_eq!(missing_plan["code"], json!("E_ARG_MISSING_ARGUMENT"));
        assert!(!root.join(".iocmcp").exists(), "参数/路径拒绝必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// S2：读方向对 CubeMX 安装目录无条件放行，但写方向（`.iocmcp` 事务目录）必须拒绝。
    ///
    /// 用「路径里含 `/st/stm32cubemx`」的临时目录复刻 S2 语义（真实 `C:\ST\STM32CubeMX`
    /// 不可写，不适合做测试目标）；判据是**零落盘**，不是只返回一个码。
    #[test]
    fn apply_rejects_s2_write_scope_before_creating_anything() {
        let root = support::temp_project("apply-s2");
        let project = root.join("st").join("stm32cubemx").join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let ioc = project.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        // 允许根覆盖整个临时工程：读方向仍会放行 S2 路径，只有写方向该拒绝。
        let services = Services::offline(vec![root.clone()]);
        let before = support::snapshot(&root);
        let json = apply_changes(
            &services,
            &apply_args(&ioc, plan, &sha, "ack-s2"),
        )
        .to_json();
        assert_eq!(json["code"], json!("E_PATH_FORBIDDEN"), "{json}");
        assert_eq!(json["details"]["reason"], json!("path_forbidden"));
        assert!(
            json["message"].as_str().unwrap().contains("S2"),
            "必须点明 S2：{}",
            json["message"]
        );
        assert_eq!(json["launches"], json!(0));
        assert!(!project.join(".iocmcp").exists(), "S2 拒绝不得创建工作目录");
        assert_eq!(support::snapshot(&root), before, "S2 命中必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 钉住当前语义：回执按**结果字节**寻址，因此同一份源字节 + 不同 plan /
    /// 不同 `human_ack_id` 会复用首份回执（C3 审计链的已知缺口，见文档 §7）。
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn receipt_is_keyed_by_bytes_so_new_ack_and_plan_reuse_the_first_receipt() {
        let root = support::temp_project("apply-receipt-reuse");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let bytes = std::fs::read(&ioc).unwrap();
        let sha = ioc_core::sha256::sha256_hex(&bytes);
        let services = services(&root);

        let plan_a = support::plan_payload(&ioc, &sha, &support::sample_changes());
        let first = apply_changes(
            &services,
            &apply_args(&ioc, plan_a.clone(), &sha, "ack-1"),
        )
        .to_json();
        assert_eq!(first["details"]["receipt_created"], json!(true));
        let receipt_path = first["details"]["receipt_path"].as_str().unwrap().to_string();
        let stored: Value =
            serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
        assert_eq!(stored["human_ack_id"], json!("ack-1"));

        // 不同 changes ⇒ 不同 plan_id；同一份源字节 ⇒ 同一回执 key。
        let other_changes = json!([{"kind": "ip_param", "ip": "SPI1", "param": "Mode", "value": "1"}]);
        let plan_b = support::plan_payload(&ioc, &sha, &other_changes);
        assert_ne!(plan_a["plan_id"], plan_b["plan_id"]);
        let second = apply_changes(
            &services,
            &apply_args(&ioc, plan_b, &sha, "ack-2"),
        )
        .to_json();
        assert_eq!(second["code"], json!("OK_NOOP"), "{second}");
        assert_eq!(second["details"]["receipt_created"], json!(false));
        assert_eq!(second["details"]["receipt_path"], json!(receipt_path));
        let stored: Value =
            serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
        assert_eq!(
            stored["human_ack_id"],
            json!("ack-1"),
            "当前语义：回执不按 plan/ack 区分，复用首份（已知缺口，改动必须同步改测试与文档）"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 钉住当前语义：`plans/` 里没有该 plan_id 的记录时，apply 接受**注入的 plan**，
    /// 并且**不会**顺手创建 `plans/`（存储缺失由 `details.plan_store.state` 披露）。
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn apply_accepts_inline_plan_when_store_has_no_record() {
        let root = support::temp_project("apply-inline-plan");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let workdir = root.join(".iocmcp");
        assert!(!workdir.join("plans").exists());
        let json = apply_changes(
            &services(&root),
            &apply_args(&ioc, plan.clone(), &sha, "ack-inline"),
        )
        .to_json();
        assert_eq!(json["code"], json!("OK_NOOP"), "{json}");
        assert_eq!(json["details"]["plan_store"]["state"], json!("no_store"));
        assert!(
            !workdir.join("plans").exists(),
            "apply 不得创建 plans/（plan 存储只由 plan_changes 写）"
        );
        std::fs::create_dir(workdir.join("plans")).unwrap();
        let before = support::snapshot(&root);
        let json = apply_changes(
            &services(&root),
            &apply_args(&ioc, plan, &sha, "ack-inline"),
        ).to_json();
        assert_eq!(json["code"], "OK_NOOP", "{json}");
        assert_eq!(json["details"]["plan_store"]["state"], "absent");
        assert_eq!(support::snapshot(&root), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 非 Windows：`ioc-txn::lock` 的 OS 随机 token 未验证 ⇒ 明确后端不可用，不降级写盘。
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    #[test]
    fn apply_without_a_verified_lock_backend_is_backend_unavailable() {
        let root = support::temp_project("apply-no-lock-backend");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let (plan, sha) = plan_for(&ioc, &support::sample_changes());
        let before = support::snapshot(&root);
        let json = apply_changes(
            &services(&root),
            &apply_args(&ioc, plan, &sha, "ack-linux"),
        )
        .to_json();
        assert_eq!(json["code"], json!("E_ENV_BACKEND_UNAVAILABLE"), "{json}");
        assert_eq!(json["details"]["reason"], json!("lock_backend_unsupported"));
        assert_eq!(json["ok"], json!(false));
        assert_eq!(json["launches"], json!(0));
        assert!(!root.join(".iocmcp").join(".iocbak").exists());
        assert!(!root.join(".iocmcp").join("receipts").exists());
        assert_eq!(support::snapshot(&root), before, "无锁后端必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
    }
}
