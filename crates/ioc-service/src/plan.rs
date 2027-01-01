//! `plan_changes`（T-R5-02 服务层第一批，C5）：变更意图 → 内容寻址 plan → 原子首插落盘。
//!
//! * 解码五字段之外的入参（`ioc_path` / `changes` / `options`），未知字段一律拒绝；
//!   `options` **没有任何合法字段**（C4 定案：禁止 `target_sha256` 及任何同义字段）。
//! * 严格解析目标 `.ioc`（一次读原字节），`source_sha256` 就是这份原字节的摘要。
//! * 发布前拒绝契约 §8.3 表 A 的显式写入；表 B 不硬拒，只以 `unverified_write` warn 披露。
//! * `plan_id = sha256(canonical({changes, path, source_sha256}))[:12]`，算法唯一实现是
//!   [`ioc_txn::addr::plan_id`]；本模块不做第二份哈希。
//! * 用已验收的 [`PlanStoreWrite`] 发布到 `<工程>/.iocmcp/plans/`：原子首插、同记录复用、
//!   冲突拒绝、30 min TTL；**本模块不覆盖任何既有 plan 记录**。
//! * `launches=0`（不启动 CubeMX）；`receipt=null`（plan 不是回执）。
//!

use crate::project_store::{self as store, R5Failure, json_string};
use crate::Services;
use ioc_core::{Code, Envelope, Issue, IocFile, Parser, ProjectionDetailCode, Severity, Tool};
use ioc_txn::addr::{AddrError, NormalizedPlanInput, plan_id};
use ioc_txn::backup::{PLANS_DIR_NAME, now_secs};
use ioc_txn::plan::{
    CheckedPlanPayload, PLAN_TTL_SECS, PlanRecord, PlanRecordError, TimeContext,
};
use ioc_txn::plan_store::PlanReadError;
use ioc_txn::plan_store_write::{PlanStoreWrite, PlanWriteError, PlanWriteOutcome};
use serde_json::{Value, json};
use std::path::Path;
use std::time::Instant;

pub const MIN_CHANGES: usize = 1;
/// 上限与 `CheckedPlanPayload` 的记录校验一致（1..=200）。
pub const MAX_CHANGES: usize = 200;

/// `plan_changes` 的入参（与 `inputSchema` 同形）。
#[derive(Debug, Clone, PartialEq)]
pub struct PlanArgs {
    pub ioc_path: String,
    /// 原样回显、原样参与 `plan_id`；本批不做归一化（见模块文档）。
    pub changes: Value,
    /// schema 里存在但**没有任何合法字段**（C4）。出现任何键即拒绝。
    pub options: Option<Value>,
}

impl PlanArgs {
    /// 严格解码：未知顶层字段、非对象 `options`、非对象 `changes[]` 一律拒绝。
    pub(crate) fn from_json(value: &Value) -> Result<PlanArgs, R5Failure> {
        let object = value.as_object().ok_or_else(|| {
            R5Failure::new(
                Code::EArgBadType,
                "arguments 必须是对象",
                "bad_type",
            )
        })?;
        for key in object.keys() {
            if !matches!(key.as_str(), "ioc_path" | "changes" | "options") {
                return Err(R5Failure::new(
                    Code::EArgUnknownParam,
                    format!("plan_changes 不接受字段 {key:?}"),
                    "unknown_parameter",
                )
                .detail("field", json_string(key)));
            }
        }
        let ioc_path = object
            .get("ioc_path")
            .ok_or_else(|| {
                R5Failure::new(
                    Code::EArgMissingArgument,
                    "缺少必填字段 ioc_path",
                    "missing_argument",
                )
                .detail("field", json_string("ioc_path"))
            })?
            .as_str()
            .ok_or_else(|| {
                R5Failure::new(
                    Code::EArgBadType,
                    "ioc_path 必须是字符串",
                    "bad_type",
                )
                .detail("field", json_string("ioc_path"))
            })?
            .to_string();
        if ioc_path.is_empty() {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                "ioc_path 不能为空",
                "bad_value",
            )
            .detail("field", json_string("ioc_path")));
        }
        let changes = object
            .get("changes")
            .ok_or_else(|| {
                R5Failure::new(
                    Code::EArgMissingArgument,
                    "缺少必填字段 changes",
                    "missing_argument",
                )
                .detail("field", json_string("changes"))
            })?
            .clone();
        let items = changes.as_array().ok_or_else(|| {
            R5Failure::new(
                Code::EArgBadType,
                "changes 必须是数组",
                "bad_type",
            )
            .detail("field", json_string("changes"))
        })?;
        if !(MIN_CHANGES..=MAX_CHANGES).contains(&items.len()) {
            return Err(R5Failure::new(
                Code::EArgBadValue,
                format!(
                    "changes 长度必须在 {MIN_CHANGES}..={MAX_CHANGES}，收到 {}",
                    items.len()
                ),
                "changes_cardinality",
            )
            .detail("changes_count", json!(items.len())));
        }
        if let Some(offending) = items.iter().position(|item| !item.is_object()) {
            return Err(R5Failure::new(
                Code::EArgBadType,
                format!("changes[{offending}] 必须是对象"),
                "bad_type",
            )
            .detail("index", json!(offending)));
        }
        let options = match object.get("options") {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => Some(Value::Object(map.clone())),
            Some(_) => {
                return Err(R5Failure::new(
                    Code::EArgBadType,
                    "options 必须是对象",
                    "bad_type",
                )
                .detail("field", json_string("options")));
            }
        };
        if let Some(Value::Object(map)) = &options {
            if let Some(key) = map.keys().next() {
                return Err(R5Failure::new(
                    Code::EArgUnknownParam,
                    format!(
                        "options 没有任何合法字段（C4 定案：禁止 target_sha256 及同义字段），收到 {key:?}"
                    ),
                    "options_not_empty",
                )
                .detail("field", json_string(key)));
            }
        }
        Ok(PlanArgs {
            ioc_path,
            changes,
            options,
        })
    }
}

fn indexed_key(param: &str, prefix: &str) -> bool {
    param.strip_prefix(prefix).is_some_and(|tail| {
        !tail.is_empty() && tail.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn explicitly_unlocked(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        let text = text.trim();
        text.eq_ignore_ascii_case("false") || text == "0"
    }) || value.as_i64() == Some(0) || value.as_bool() == Some(false)
}

/// Resolve the key a structured change would write, independent of `kind`
/// spelling. Guards below classify by this key, so `gpio_param{pin:"Mcu",
/// param:"Pin2"}` cannot dodge the table just by choosing another kind.
pub(crate) fn change_field(change: &Value) -> Option<String> {
    let read = |key: &str| change.get(key)?.as_str().map(str::trim).filter(|s| !s.is_empty());
    match read("kind")? {
        "ip_param" => Some(format!("{}.{}", read("ip")?, read("param")?)),
        "gpio_param" => Some(format!("{}.{}", read("pin")?, read("param")?)),
        "pin" if change["locked"].as_bool() == Some(false) => Some(format!("{}.Locked", read("pin")?)),
        _ => None,
    }
}

/// Table A by resolved key and value (the value matters only for `Locked`).
pub(crate) fn hard_rejected_key(field: &str, value: Option<&Value>) -> bool {
    let Some((prefix, param)) = field.split_once('.') else {
        return false;
    };
    if prefix.is_empty() || param.is_empty() {
        return false;
    }
    if matches!(param, "IPParameters" | "GPIOParameters" | "NbrOfConversionFlag") {
        return true;
    }
    if param == "Locked" {
        return value.is_some_and(explicitly_unlocked);
    }
    if prefix == "Mcu"
        && (matches!(param, "IPNb" | "PinsNb") || indexed_key(param, "IP") || indexed_key(param, "Pin"))
    {
        return true;
    }
    prefix == "RCC"
        && crate::g5b::HARD_REJECT_SUFFIXES.iter().any(|tail| {
            param
                .as_bytes()
                .get(param.len().saturating_sub(tail.len())..)
                .is_some_and(|end| end.eq_ignore_ascii_case(tail.as_bytes()))
        })
}

pub(crate) fn unverified_key(field: &str) -> bool {
    let Some((prefix, param)) = field.split_once('.') else {
        return false;
    };
    if prefix.is_empty() || param.is_empty() {
        return false;
    }
    if matches!(param, "IPParameters" | "GPIOParameters" | "NbrOfConversionFlag" | "IPNb" | "PinsNb")
        || indexed_key(param, "IP")
        || indexed_key(param, "Pin")
    {
        return false;
    }
    if prefix == "RCC"
        && crate::g5b::HARD_REJECT_SUFFIXES.iter().any(|tail| {
            param
                .as_bytes()
                .get(param.len().saturating_sub(tail.len())..)
                .is_some_and(|end| end.eq_ignore_ascii_case(tail.as_bytes()))
        })
    {
        return false;
    }
    param.ends_with("Flag")
        || param.ends_with("Nb")
        || param.eq_ignore_ascii_case("master")
        || param.eq_ignore_ascii_case("slave")
}

/// Match only the explicitly evidenced Table A writes.
pub(crate) fn hard_rejected_field(change: &Value) -> Option<String> {
    let field = change_field(change)?;
    // `pin` spells the lock flag as `locked:false`, not `value`; never let a
    // stray `value` mask that condition.
    let value = if change.get("kind").and_then(Value::as_str) == Some("pin") {
        change.get("locked")
    } else {
        change.get("value")
    };
    hard_rejected_key(&field, value).then_some(field)
}

/// 表 B 命中：只披露、不阻断。按解析后的 key 判定，见 [`unverified_key`]。
pub(crate) fn table_b_field(change: &Value) -> Option<String> {
    let field = change_field(change)?;
    unverified_key(&field).then_some(field)
}

/// 正式入口：返回**已成型**的 16 键信封（成功与失败同形）。
pub fn plan_changes(services: &Services, args: &Value) -> Envelope {
    let started = Instant::now();
    let args = match PlanArgs::from_json(args) {
        Ok(args) => args,
        Err(failure) => return failure.into_envelope(Tool::PlanChanges),
    };
    match plan_inner(services, &args, started) {
        Ok(envelope) => envelope,
        Err(failure) => failure.into_envelope(Tool::PlanChanges),
    }
}

fn plan_inner(
    services: &Services,
    args: &PlanArgs,
    started: Instant,
) -> Result<Envelope, R5Failure> {
    // 1. 读授权 + 静态核对 + 一次读原字节。
    let path = store::authorize_input(services, &args.ioc_path)?;
    let bytes = store::read_input(&path)?;

    // 2. 严格解析（plan 阶段只要求可读；字节往返断言是 apply 的落盘闸，见 apply.rs）。
    let file = IocFile::parse(&bytes, Parser::Strict).map_err(|error| {
        R5Failure::new(
            Code::ECfgCorrupt,
            format!("`{}` 严格解析失败：{error}", store::posix(&path)),
            "strict_parse_failed",
        )
        .detail("stage", json_string("parse"))
        .detail("ioc_path", json_string(&store::posix(&path)))
    })?;
    // Check the complete batch before PlanStore can create any directory or record.
    if let Some((index, field)) = args.changes.as_array().into_iter().flatten().enumerate()
        .find_map(|(index, change)| hard_rejected_field(change).map(|field| (index, field)))
    {
        return Err(R5Failure::new(
            Code::EArgBadValue,
            format!("不能直接写入 {field}：契约 §8.3 表 A 禁止写入该字段"),
            "bad_value",
        )
        .detail("field", json!(field.clone()))
        .detail("rejected_field", json!(field.clone()))
        .detail("index", json!(index))
        .issue_target(field));
    }
    let canonical = file.to_bytes() == bytes;

    // 3. 内容寻址：唯一实现是 ioc-txn::addr。
    let posix_path = store::posix(&path);
    let source_sha256 = ioc_core::sha256::sha256_hex(&bytes);
    let input = NormalizedPlanInput::from_normalized(&posix_path, &source_sha256, &args.changes)
        .map_err(addr_failure)?;
    let plan_id = plan_id(&input).map_err(addr_failure)?;

    // 4. plan payload（形状与 `ioc-txn` 冻结 fixture 一致；`expanded_steps` 为空见 §边界）。
    let payload = json!({
        "plan_id": plan_id,
        "ioc_path": posix_path,
        "source_sha256": source_sha256,
        "changes_echo": args.changes,
        "target_sha256": Value::Null,
        "expanded_steps": [],
        "notes": [
            "本批未接入变更归一化/展开器：changes_echo 原样回显，expanded_steps 为空；apply 不执行步骤",
            "target_sha256=null：计划阶段还没有落盘结果，apply 之后才有",
        ],
        "predicted_changes": {"added": {}, "removed": {}, "changed": {}, "token_changed": {}},
    });
    let checked = CheckedPlanPayload::validate_data(payload.clone()).map_err(|error| {
        R5Failure::new(
            Code::EArgBadValue,
            format!("plan payload 不满足记录域校验：{error}"),
            "plan_payload_invalid",
        )
        .detail("plan_id", json_string(&plan_id))
    })?;
    let now = now_secs();
    let time = TimeContext {
        now,
        last_observed: None,
    };
    let record = PlanRecord::new(checked, time).map_err(|error| {
        R5Failure::new(
            Code::EArgBadValue,
            format!("plan 记录构造失败：{error}"),
            "plan_record_invalid",
        )
    })?;

    // 5. 发布：原子首插 / 同记录复用 / 冲突拒绝 / TTL 拒绝，全部由 PlanStoreWrite 判定。
    let plans_dir = store::project_subdir(services, &path, PLANS_DIR_NAME)?;
    let writer = PlanStoreWrite::check_explicit_root(&plans_dir).map_err(map_write_error)?;
    let outcome = writer.put(&record, time).map_err(map_write_error)?;

    // 6. 信封：成功态按 outcome 区分 inserted / reused / committed-unconfirmed。
    let expires_at = now.saturating_add(PLAN_TTL_SECS);
    let record_path = plans_dir.join(format!("{plan_id}.json"));
    let mut issues: Vec<Issue> = Vec::new();
    let mut warned: Vec<String> = Vec::new();
    for change in args.changes.as_array().into_iter().flatten() {
        if let Some(field) = table_b_field(change) {
            if warned.iter().any(|seen| seen == &field) {
                continue;
            }
            warned.push(field.clone());
            issues.push(Issue::projection_warn(
                ProjectionDetailCode::UnverifiedWrite,
                field.clone(),
                format!(
                    "{field} 属契约 §8.3 表 B（证据强度 unverified）：只披露、不阻断；apply 前请确认"
                ),
            ));
        }
    }
    if !canonical {
        issues.push(Issue::new(
            None::<Code>,
            Severity::Warn,
            None::<String>,
            "输入不是 CubeMX 规范字节（read→write 往返不等）：plan 仍已发布，但 apply_changes 会在\
             取锁前用同一断言拒绝；请用 CubeMX 保存后的文件重新 plan",
        ));
    }
    match outcome {
        PlanWriteOutcome::Inserted { created_at, .. } => Ok(ok_envelope(
            issues,
            "inserted",
            payload,
            &plan_id,
            &posix_path,
            &source_sha256,
            &plans_dir,
            &record_path,
            created_at,
            expires_at,
            args.changes.as_array().map(Vec::len).unwrap_or(0),
            started,
        )),
        PlanWriteOutcome::Reused { created_at } => Ok(ok_envelope(
            issues,
            "reused",
            payload,
            &plan_id,
            &posix_path,
            &source_sha256,
            &plans_dir,
            &record_path,
            created_at,
            expires_at,
            args.changes.as_array().map(Vec::len).unwrap_or(0),
            started,
        )
        .with_note("plan_id 已有相同记录且仍新鲜：复用既有 plan，未重写 plans/ 下的任何字节")
        .with_detail("reused", json!(true))),
        PlanWriteOutcome::CommittedUnconfirmed { created_at, failure } => {
            let message = format!(
                "plan 记录已写入 {} 但确认读回失败：{failure}；不得重写或回移该记录",
                store::posix(&record_path)
            );
            Ok(R5Failure::new(Code::EConfNotConverged, message, "plan_publish_unconfirmed")
                .detail("plan_id", json_string(&plan_id))
                .detail("store_state", json_string("committed_unconfirmed"))
                .detail("status", json!("committed_unconfirmed"))
                .detail("committed", json!(true))
                .detail("retry_safe", json!(false))
                .detail("created_at", json!(created_at))
                .detail("record_path", json_string(&store::posix(&record_path)))
                .detail(
                    "plan",
                    payload,
                )
                .note("本记录可能已在盘上：勿删除、勿重写、勿当失败重试；由人核对 plans/ 目录")
                .into_envelope(Tool::PlanChanges))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ok_envelope(
    issues: Vec<Issue>,
    store_state: &'static str,
    payload: Value,
    plan_id: &str,
    ioc_path: &str,
    source_sha256: &str,
    plans_dir: &Path,
    record_path: &Path,
    created_at: u64,
    expires_at: u64,
    changes_count: usize,
    started: Instant,
) -> Envelope {
    let message = format!(
        "plan 已发布：plan_id={plan_id}，{changes_count} 条变更 → 0 步展开（本批无展开器），\
         0 启动、未写 .ioc；存储状态 {store_state}"
    );
    let mut envelope = Envelope::from_code_issues(Code::Ok, issues, Tool::PlanChanges)
        .with_message(message)
        .with_elapsed_s(started.elapsed().as_secs_f64())
        .with_launches(0)
        .with_detail("plan_id", json_string(plan_id))
        .with_detail("store_state", json_string(store_state))
        .with_detail("plans_root", json_string(&store::posix(plans_dir)))
        .with_detail("record_path", json_string(&store::posix(record_path)))
        .with_detail("created_at", json!(created_at))
        .with_detail("expires_at", json!(expires_at))
        .with_detail("ttl_secs", json!(PLAN_TTL_SECS))
        .with_detail("ioc_path", json_string(ioc_path))
        .with_detail("source_sha256", json_string(source_sha256))
        .with_detail("changes_count", json!(changes_count))
        .with_data("plan", payload.clone())
        .with_data("plan_id", json_string(plan_id))
        .with_data(
            "store",
            json!({
                "root": store::posix(plans_dir),
                "path": store::posix(record_path),
                "state": store_state,
                "created_at": created_at,
                "expires_at": expires_at,
                "ttl_secs": PLAN_TTL_SECS,
            }),
        )
        .with_note("launches=0：plan 阶段不启动 CubeMX；本工具不写 .ioc，只写 plans/ 记录");
    envelope = envelope.with_elapsed_s(started.elapsed().as_secs_f64());
    envelope
}

fn addr_failure(error: AddrError) -> R5Failure {
    let reason = match error {
        AddrError::UnsupportedJson => "changes_json_domain",
        AddrError::InvalidChanges => "changes_domain",
        AddrError::InvalidSourceSha => "source_sha_domain",
        AddrError::InvalidPath => "path_domain",
        _ => "address_domain",
    };
    R5Failure::new(
        Code::EArgBadValue,
        format!("plan 地址计算被拒绝（{reason}）：{error}"),
        reason,
    )
}

/// `PlanWriteError` → 公开码（全闭集；新增错误行见文档 §错误映射）。
fn map_write_error(error: PlanWriteError) -> R5Failure {
    let (code, reason): (Code, &'static str) = match &error {
        PlanWriteError::Read(read) => match read {
            PlanReadError::Corrupt(_) | PlanReadError::Time(_) => {
                (Code::ECfgCorrupt, "plan_record_corrupt")
            }
            PlanReadError::InvalidRoot
            | PlanReadError::RootMissing
            | PlanReadError::LinkOrReparse
            | PlanReadError::NotDirectory
            | PlanReadError::NotRegularFile => (Code::EPathForbidden, "plans_root_unusable"),
            PlanReadError::TooLarge => (Code::EArgBadValue, "plan_record_too_large"),
            PlanReadError::Io { .. } => (Code::EPathNotFound, "plan_io"),
        },
        PlanWriteError::Record(record) => match record {
            PlanRecordError::PayloadConflict | PlanRecordError::AddressCollision => {
                (Code::EConfIndexUntrusted, "plan_record_conflict")
            }
            _ => (Code::ECfgCorrupt, "plan_record_invalid"),
        },
        PlanWriteError::Expired(_) => (Code::EConfPlanStale, "plan_expired"),
        PlanWriteError::TooLarge { .. } => (Code::EArgBadValue, "plan_record_too_large"),
        PlanWriteError::Temp { .. }
        | PlanWriteError::Publish { .. }
        | PlanWriteError::TempCleanup { .. } => (Code::EPathNotFound, "plan_publish_io"),
        PlanWriteError::ConcurrentRemoval => (Code::EConfIndexUntrusted, "plan_leaf_vanished"),
    };
    let mut failure = R5Failure::new(code, error.to_string(), reason)
        .detail("stage", json_string("store"));
    match &error {
        PlanWriteError::Temp { operation, path, .. } => {
            failure = failure
                .detail("operation", json_string(operation))
                .detail("path", json_string(&store::posix(path)));
        }
        PlanWriteError::Publish { path, .. } => {
            failure = failure.detail("path", json_string(&store::posix(path)));
        }
        PlanWriteError::TempCleanup { path, .. } => {
            failure = failure.detail("path", json_string(&store::posix(path)));
        }
        PlanWriteError::Read(PlanReadError::Io { operation, .. }) => {
            failure = failure.detail("operation", json_string(operation));
        }
        _ => {}
    }
    failure
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r5_test_support as support;
    use std::path::PathBuf;
    use ioc_txn::plan::{CheckedPlanPayload, PlanRecord, TimeContext};

    fn services(root: &Path) -> Services {
        Services::offline(vec![root.to_path_buf()])
    }

    fn args_for(ioc: &Path, changes: Value) -> Value {
        json!({
            "ioc_path": ioc.to_string_lossy(),
            "changes": changes,
        })
    }

    fn plans_dir(root: &Path) -> PathBuf {
        root.join(".iocmcp").join(PLANS_DIR_NAME)
    }

    fn seed_record(root: &Path, ioc: &Path, changes: &Value, created_at: u64) -> (String, PathBuf) {
        let bytes = std::fs::read(ioc).expect("read ioc");
        let sha = ioc_core::sha256::sha256_hex(&bytes);
        let payload = support::plan_payload(ioc, &sha, changes);
        let plan_id = payload["plan_id"].as_str().unwrap().to_string();
        let checked = CheckedPlanPayload::validate_data(payload).expect("checked payload");
        let record = PlanRecord::new(
            checked,
            TimeContext {
                now: created_at,
                last_observed: None,
            },
        )
        .expect("record");
        let directory = plans_dir(root);
        std::fs::create_dir_all(&directory).expect("create plans dir");
        let leaf = directory.join(format!("{plan_id}.json"));
        std::fs::write(&leaf, record.encode().expect("encode record")).expect("seed record");
        (plan_id, leaf)
    }

    #[test]
    fn plan_changes_publishes_a_record_and_reuses_it() {
        let root = support::temp_project("plan-publish");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let services = services(&root);
        let args = args_for(&ioc, support::sample_changes());

        let envelope = plan_changes(&services, &args);
        let json = envelope.to_json();
        assert_eq!(json.as_object().unwrap().len(), 16, "必须 16 键");
        assert_eq!(json["ok"], json!(true), "{json}");
        assert_eq!(json["code"], json!("OK"));
        assert_eq!(json["launches"], json!(0), "plan 零启动");
        assert_eq!(json["receipt"], json!(null), "plan 不是回执");
        assert_eq!(json["artifacts"]["files"], json!([]), "plan 不是产物");
        assert_eq!(json["details"]["store_state"], json!("inserted"));
        let plan_id = json["details"]["plan_id"].as_str().expect("plan_id").to_string();
        assert_eq!(plan_id.len(), 12);
        assert_eq!(json["data"]["plan_id"], json!(plan_id));
        assert_eq!(
            json["data"]["plan"]["changes_echo"],
            support::sample_changes()
        );
        assert_eq!(json["data"]["plan"]["target_sha256"], json!(null));
        assert_eq!(json["data"]["plan"]["expanded_steps"], json!([]));
        let record = plans_dir(&root).join(format!("{plan_id}.json"));
        assert!(record.is_file(), "plan 记录必须落盘：{}", record.display());
        assert_eq!(json["details"]["expires_at"].as_u64().unwrap(), json["details"]["created_at"].as_u64().unwrap() + PLAN_TTL_SECS);

        let before = support::snapshot(&root);
        let again = plan_changes(&services, &args).to_json();
        assert_eq!(again["code"], json!("OK"));
        assert_eq!(again["details"]["store_state"], json!("reused"));
        assert_eq!(again["details"]["reused"], json!(true));
        assert_eq!(support::snapshot(&root), before, "复用必须零写");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn table_a_rejects_before_publishing_any_part_of_the_plan() {
        let root = support::temp_project("plan-hard-no-write");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let services = services(&root);
        let before = support::snapshot(&root);
        for (change, field) in [
            (json!({"kind":"gpio_param","pin":"QaPin","param":"GPIOParameters","value":"Q"}), "QaPin.GPIOParameters"),
            (json!({"kind":"ip_param","ip":"Mcu","param":"IPNb","value":"1"}), "Mcu.IPNb"),
            (json!({"kind":"ip_param","ip":"ADC1","param":"IPParameters","value":"Q"}), "ADC1.IPParameters"),
            (json!({"kind":"gpio_param","pin":"QaPin","param":"Locked","value":" FaLsE "}), "QaPin.Locked"),
            (json!({"kind":"gpio_param","pin":"QaPin","param":"Locked","value":0}), "QaPin.Locked"),
            (json!({"kind":"pin","pin":"QaPin","signal":"GPIO_Output","locked":false}), "QaPin.Locked"),
            (json!({"kind":"ip_param","ip":"ADC1","param":"NbrOfConversionFlag","value":"1"}), "ADC1.NbrOfConversionFlag"),
            (json!({"kind":"ip_param","ip":"Mcu","param":"PinsNb","value":"2"}), "Mcu.PinsNb"),
            (json!({"kind":"ip_param","ip":"RCC","param":"QaFreq_VALUE","value":"1"}), "RCC.QaFreq_VALUE"),
            (json!({"kind":"ip_param","ip":"Mcu","param":"Pin13","value":"Q"}), "Mcu.Pin13"),
            (json!({"kind":"ip_param","ip":"Mcu","param":"IP13","value":"Q"}), "Mcu.IP13"),
            // Kind must not be able to dodge the table: the key is what matters.
            (json!({"kind":"gpio_param","pin":"Mcu","param":"Pin2","value":"Q"}), "Mcu.Pin2"),
            (json!({"kind":"gpio_param","pin":"QaPin","param":"IPParameters","value":"Q"}), "QaPin.IPParameters"),
            (json!({"kind":"ip_param","ip":"QaPin","param":"GPIOParameters","value":"Q"}), "QaPin.GPIOParameters"),
        ] {
            let ordinary = json!({"kind":"ip_param","ip":"TIM6","param":"Prescaler","value":"100"});
            let result = services.dispatch(Tool::PlanChanges, args_for(&ioc, json!([ordinary, change]))).to_json();
            assert_eq!(result["code"], "E_ARG_BAD_VALUE", "{field}: {result}");
            assert_eq!(result["details"]["field"], field, "{result}");
            assert_eq!(result["details"]["index"], 1, "{result}");
            assert_eq!(result["launches"], 0);
            assert_eq!(result["artifacts"]["files"], json!([]));
            assert_eq!(result["details"]["rejected_field"], field, "{result}");
            let issue = &result["issues"][0];
            assert_eq!(issue.as_object().unwrap().len(), 6, "{result}");
            assert_eq!(issue["level"], json!("error"), "{result}");
            assert_eq!(issue["code"], json!("E_ARG_BAD_VALUE"), "{result}");
            assert_eq!(issue["target"], json!(field), "{result}");
            assert_eq!(result["issues"].as_array().unwrap().len(), 1, "{result}");
            assert_eq!(support::snapshot(&root), before);
            assert!(!root.join(".iocmcp").exists());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn table_b_warns_but_still_publishes_the_plan() {
        let root = support::temp_project("plan-table-b-warn");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let services = services(&root);
        for (change, field) in [
            (json!({"kind":"ip_param","ip":"QaProbeIp","param":"master","value":"1"}), "QaProbeIp.master"),
            (json!({"kind":"ip_param","ip":"QaProbeIp","param":"slave","value":"1"}), "QaProbeIp.slave"),
            (json!({"kind":"ip_param","ip":"QaProbeIp","param":"RequestsNb","value":"1"}), "QaProbeIp.RequestsNb"),
            (json!({"kind":"ip_param","ip":"QaProbeIp","param":"ThirdPartyNb","value":"1"}), "QaProbeIp.ThirdPartyNb"),
            (json!({"kind":"ip_param","ip":"QaProbeIp","param":"QaProbeFlag","value":"1"}), "QaProbeIp.QaProbeFlag"),
            (json!({"kind":"ip_param","ip":"QaProbeIp","param":"QaProbeNb","value":"1"}), "QaProbeIp.QaProbeNb"),
            (json!({"kind":"ip_param","ip":"QaProbeIp","param":"Master","value":"1"}), "QaProbeIp.Master"),
        ] {
            let result = services.dispatch(Tool::PlanChanges, args_for(&ioc, json!([change]))).to_json();
            assert_eq!(result["code"], "OK", "{field}: {result}");
            assert_eq!(result["ok"], true, "{field}");
            assert_eq!(result["details"]["store_state"], "inserted", "{field}");
            let issue = &result["issues"][0];
            assert_eq!(issue["severity"], "warn", "{field}: {result}");
            assert_eq!(issue["code"], Value::Null, "{field}");
            assert_eq!(issue["level"], "warn", "{field}");
            assert_eq!(issue["detail_code"], "unverified_write", "{field}");
            assert_eq!(issue["target"], json!(field), "{field}");
            assert_eq!(result["issues"].as_array().unwrap().len(), 1, "{field}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn table_b_boundaries_and_duplicate_changes() {
        let root = support::temp_project("plan-table-b-boundaries");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let services = services(&root);
        // 非表 B：Freq 族只对 RCC 属表 A；小写 ipnb / masterx 不命中；gpio 的 Flag 属表 B。
        let changes = json!([
            {"kind":"ip_param","ip":"QaProbeIp","param":"QaProbeFreq_VALUE","value":"1"},
            {"kind":"ip_param","ip":"QaProbeIp","param":"ipnb","value":"1"},
            {"kind":"ip_param","ip":"QaProbeIp","param":"masterx","value":"1"},
            {"kind":"gpio_param","pin":"QaPin","param":"QaProbeFlag","value":"1"}
        ]);
        let result = services.dispatch(Tool::PlanChanges, args_for(&ioc, changes)).to_json();
        assert_eq!(result["code"], "OK", "{result}");
        let issues = result["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1, "{result}");
        assert_eq!(issues[0]["target"], json!("QaPin.QaProbeFlag"), "{result}");
        assert_eq!(issues[0]["detail_code"], "unverified_write", "{result}");
        // 同一 target 重复出现只告警一次。
        let duplicate = json!([
            {"kind":"ip_param","ip":"QaProbeIp","param":"master","value":"1"},
            {"kind":"ip_param","ip":"QaProbeIp","param":"master","value":"2"}
        ]);
        let again = services.dispatch(Tool::PlanChanges, args_for(&ioc, duplicate)).to_json();
        assert_eq!(again["code"], "OK", "{again}");
        let issues = again["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1, "{again}");
        assert_eq!(issues[0]["target"], json!("QaProbeIp.master"), "{again}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn table_a_does_not_reject_a_related_but_different_field() {
        let root = support::temp_project("plan-hard-boundaries");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let changes = json!([
            {"kind":"gpio_param","pin":"QaPin","param":"Locked","value":true},
            {"kind":"pin","pin":"QaPin","signal":"GPIO_Output"},
            {"kind":"ip_param","ip":"QaIp","param":"Pin13","value":"Q"},
            {"kind":"ip_param","ip":"Mcu","param":"Pin13x","value":"Q"},
            {"kind":"ip_param","ip":"Mcu","param":"ipnb","value":"Q"},
            {"kind":"ip_param","ip":"QaIp","param":"BusFreq_VALUE","value":"Q"},
            {"kind":"ip_param","ip":"RCC","param":"BusFreq_VALUES","value":"Q"},
            {"kind":"ip_param","ip":"QaIp","param":"QaFlag","value":"Q"},
            {"kind":"ip_param","ip":"QaIp","param":"slave","value":"Q"},
        ]);
        let result = services(&root).dispatch(Tool::PlanChanges, args_for(&ioc, changes.clone())).to_json();
        assert_eq!(result["code"], "OK", "{result}");
        assert_eq!(result["data"]["plan"]["changes_echo"], changes, "{result}");
        assert_eq!(std::fs::read_dir(plans_dir(&root)).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_changes_rejects_bad_arguments_with_existing_codes() {
        let root = support::temp_project("plan-args");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let services = services(&root);

        let json = plan_changes(&services, &json!({})).to_json();
        assert_eq!(json["code"], json!("E_ARG_MISSING_ARGUMENT"));
        assert_eq!(json.as_object().unwrap().len(), 16);
        assert_eq!(json["launches"], json!(0));

        let empty = plan_changes(&services, &args_for(&ioc, json!([]))).to_json();
        assert_eq!(empty["code"], json!("E_ARG_BAD_VALUE"));
        assert_eq!(empty["details"]["reason"], json!("changes_cardinality"));
        assert!(empty["details"].get("rejected_field").is_none(), "{empty}");
        let issue = &empty["issues"][0];
        assert_eq!(issue.as_object().unwrap().len(), 4, "{empty}");
        assert!(issue.get("target").is_none(), "{empty}");
        assert!(issue.get("level").is_none(), "{empty}");

        let too_many = plan_changes(
            &services,
            &args_for(&ioc, Value::Array(vec![json!({"kind": "ip_param"}); MAX_CHANGES + 1])),
        )
        .to_json();
        assert_eq!(too_many["code"], json!("E_ARG_BAD_VALUE"));

        let not_object = plan_changes(&services, &args_for(&ioc, json!(["x"]))).to_json();
        assert_eq!(not_object["code"], json!("E_ARG_BAD_TYPE"));

        let unknown = plan_changes(
            &services,
            &json!({"ioc_path": ioc.to_string_lossy(), "changes": support::sample_changes(), "extra": 1}),
        )
        .to_json();
        assert_eq!(unknown["code"], json!("E_ARG_UNKNOWN_PARAM"));

        // C4：options 没有任何合法字段，尤其不允许 target_sha256。
        let c4 = plan_changes(
            &services,
            &json!({
                "ioc_path": ioc.to_string_lossy(),
                "changes": support::sample_changes(),
                "options": {"target_sha256": "x"},
            }),
        )
        .to_json();
        assert_eq!(c4["code"], json!("E_ARG_UNKNOWN_PARAM"));
        assert_eq!(c4["details"]["reason"], json!("options_not_empty"));
        assert!(c4["details"].get("target_sha256").is_none());
        assert!(
            !plans_dir(&root).exists(),
            "参数错误不得创建 plans/ 目录（零落盘）"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_changes_warns_but_publishes_for_noncanonical_input() {
        // `no_header_at_all`：严格解析通过，但 to_bytes 会补固定注释头 ⇒ 非规范。
        let root = support::temp_project("plan-noncanonical");
        let ioc = root.join("a.ioc");
        std::fs::write(&ioc, b"Mcu.Name=STM32G474VETx\r\n").unwrap();
        let services = services(&root);
        let json = plan_changes(&services, &args_for(&ioc, support::sample_changes())).to_json();
        assert_eq!(json["code"], json!("OK"), "plan 不拒绝非规范输入（apply 才拒绝）");
        assert_eq!(json["judgement"], json!("pass_with_warnings"));
        let issues = json["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0]["severity"], json!("warn"));
        assert_eq!(issues[0]["code"], json!(null), "warn 不携带业务码");
        assert!(issues[0]["message"].as_str().unwrap().contains("apply_changes"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_changes_expired_record_is_plan_stale_and_not_rewritten() {
        let root = support::temp_project("plan-expired");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let changes = support::sample_changes();
        let now = now_secs();
        let (_id, leaf) = seed_record(&root, &ioc, &changes, now - PLAN_TTL_SECS - 200);
        let before = std::fs::read(&leaf).unwrap();
        let services = services(&root);
        let json = plan_changes(&services, &args_for(&ioc, changes.clone())).to_json();
        assert_eq!(json["code"], json!("E_CONF_PLAN_STALE"));
        assert_eq!(json["ok"], json!(false));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["details"]["reason"], json!("plan_expired"));
        assert_eq!(std::fs::read(&leaf).unwrap(), before, "过期记录不得刷新/覆盖");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_changes_refuses_to_clobber_a_corrupt_record() {
        let root = support::temp_project("plan-corrupt");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let changes = support::sample_changes();
        let bytes = std::fs::read(&ioc).unwrap();
        let sha = ioc_core::sha256::sha256_hex(&bytes);
        let plan_id = support::plan_id_for(&ioc, &sha, &changes);
        let directory = plans_dir(&root);
        std::fs::create_dir_all(&directory).unwrap();
        let leaf = directory.join(format!("{plan_id}.json"));
        let garbage = b"{not a plan record}";
        std::fs::write(&leaf, garbage).unwrap();
        let services = services(&root);
        let json = plan_changes(&services, &args_for(&ioc, changes)).to_json();
        assert_eq!(json["code"], json!("E_CFG_CORRUPT"), "{json}");
        assert_eq!(json["details"]["reason"], json!("plan_record_corrupt"));
        assert_eq!(std::fs::read(&leaf).unwrap(), garbage, "损坏记录不得被覆盖");
        let leftovers: Vec<String> = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name().to_string_lossy().to_string()))
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "不得残留临时文件：{leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_changes_rejects_paths_outside_allowed_roots_without_writing() {
        let root = support::temp_project("plan-forbidden");
        let outside = support::temp_project("plan-forbidden-elsewhere");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let services = Services::offline(vec![outside.clone()]);
        let json = plan_changes(&services, &args_for(&ioc, support::sample_changes())).to_json();
        assert_eq!(json["code"], json!("E_PATH_FORBIDDEN"));
        assert_eq!(json["details"]["reason"], json!("path_forbidden"));
        assert!(!plans_dir(&root).exists(), "越界请求零落盘");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// S2：plan 的写方向同样拒绝 CubeMX 安装目录（读方向放行是刻意的）。
    #[test]
    fn plan_changes_rejects_s2_write_scope_without_creating_plans() {
        let root = support::temp_project("plan-s2");
        let project = root.join("st").join("stm32cubemx").join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let ioc = project.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let services = Services::offline(vec![root.clone()]);
        let before = support::snapshot(&root);
        let json = plan_changes(&services, &args_for(&ioc, support::sample_changes())).to_json();
        assert_eq!(json["code"], json!("E_PATH_FORBIDDEN"), "{json}");
        assert_eq!(json["details"]["reason"], json!("path_forbidden"));
        assert!(!project.join(".iocmcp").exists());
        assert_eq!(support::snapshot(&root), before, "S2 命中必须零落盘");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_changes_never_modifies_the_ioc() {
        let root = support::temp_project("plan-readonly-ioc");
        let ioc = root.join("a.ioc");
        let original = support::write_canonical_ioc(&ioc);
        let services = services(&root);
        let _ = plan_changes(&services, &args_for(&ioc, support::sample_changes())).to_json();
        assert_eq!(std::fs::read(&ioc).unwrap(), original);
        let _ = std::fs::remove_dir_all(&root);
    }
}
