//! `ioc-service` —— 八个 MCP 工具的应用层实现（B3/B4/B5，D7 / D8）。
//!
//! 持有 `Option<Box<dyn CubeMxRunner>>`，`launches` 的唯一计数点在
//! `runner.rs` 的实际调用处。六处契约分歧 C1–C6 与三处文档修正全部在此层
//! 落地：`validate_ioc` 默认 `static`、`rollback_ioc` 的 XOR、`apply_changes`
//! 的 `human_ack_id` 每次必填、无 `target_sha256` 字段、plan 落盘、取锁过闸。
//!
//! 硬规则②：本 crate 不依赖 `ioc-mcp` / `ioc-cli`，可脱离 stdio 独立测试。
//!
//! Public-source profile: non-generation services retain their normal dispatch.
//! Both generation tool names retain their schemas for compatibility, but are
//! unconditionally unavailable. They never access input paths, external tools,
//! or output directories. No code-generation backend is included.

pub mod env_probe;
mod apply;
mod generate;
mod plan;
mod project_store;
mod rollback;
pub mod runner;
#[cfg(test)]
mod r5_test_support;
pub mod g5b;
pub mod inspect;
pub mod schema;
pub mod selfcheck;
pub mod validate;

pub use apply::{apply_changes, ApplyArgs, VERIFIED_WRITE_ENV};
pub use env_probe::env_probe;
pub use g5b::{
    CLOCK_INPUT_KEYS, ClocksProjection, KeysProjection, NON_WRITABLE_REASONS, NonWritableReason,
    PeripheralProjection,
};
pub use inspect::{
    inspect_ioc, inspect_ioc_with_modes_probe, InspectArgs, DEFAULT_SECTIONS, DERIVED_NOTE,
    NOTABLE_LIMIT, SECTION_NAMES,
};
pub use generate::{generate_project, GenerateArgs};
pub use plan::{plan_changes, PlanArgs, MAX_CHANGES, MIN_CHANGES};
pub use runner::{
    count_generated_files, CubeMxRunner, GeneratedFiles, ProcessCubeMxRunner, RanScript, RunError,
    RunOutcome, RunRequest,
};
pub use rollback::{rollback_ioc, RollbackArgs, NOT_ROLLED_BACK, ROLLBACK_SCOPE};
pub use selfcheck::BootSelfcheck;
// 生产 DB 装配（ARCH §10.10.6）的唯一入口 seam：`ioc-cli` 不直接依赖 `ioc-db`，
// 经本 crate 的 re-export 拿到「只读装载 + 用户缓存 + 指纹失效」与默认安装根。
// 只暴露既有 `ioc-db` API，不在此处做任何装配决策（装配点在 `ioc-cli::build_services`）。
pub use ioc_db::{
    load as load_db, load_with_cache as load_db_with_cache, DbIndex, DbPaths, DEFAULT_DB_ROOT,
};
pub use ioc_txn::{Receipt, ReceiptError, ReceiptStore, SelfcheckItem, SelfcheckReport};
pub use validate::{validate_ioc, ValidateArgs, DEFAULT_TIER, TIERS};

use ioc_core::{Code, Envelope, Issue, Severity, Tool};
use serde_json::{json, Value};
use std::path::PathBuf;
use thiserror::Error;

/// 应用层服务容器。
#[derive(Clone)]
pub struct Services {
    /// DB 索引（无 CubeMX 安装时为 `DbIndex::default()`，规则层不依赖 DB 也能跑）。
    pub db: ioc_db::DbIndex,
    /// S1 允许根（`guard` 用）。
    pub allowed_roots: Vec<PathBuf>,
    /// 环境基线（`env_probe` 与写盘闸的对照；`None` 时 `env_probe` 报 `E_ENV_MISSING`）。
    pub manifest: Option<ioc_env::Manifest>,
    /// 本次探测到的实际环境（boot 注入；单测可注入假值）。
    pub environment: ioc_env::Environment,
    /// 启动自检是否通过；`false` 时 plan/apply/rollback 拒绝。生成工具始终不可用。
    pub write_tools_enabled: bool,
    /// `apply_changes` 的单标量真实写入开关（默认 `false` ⇒ 只登记 OK_NOOP）。
    pub apply_verified_write: bool,
    /// 回执存储（`receipt.selfcheck()` 的数据源）。
    pub receipt_store: ioc_txn::ReceiptStore,
    /// Legacy configuration field; generation is unavailable regardless of this value.
    pub offline_scratch_root: Option<PathBuf>,
    /// Legacy configuration field; does not enable generation.
    pub offline_expected_db_release: Option<String>,
    /// Optional local runner for explicitly requested inspect/validate load-only
    /// operations; it cannot enable either generation tool.
    pub runner: Option<std::sync::Arc<dyn runner::CubeMxRunner>>,
    /// Legacy generation configuration; unused in the public-source profile.
    pub pio_core_dir: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `dyn CubeMxRunner` is not `Debug`; print only whether a runner is wired.
        formatter
            .debug_struct("Services")
            .field("db", &self.db)
            .field("allowed_roots", &self.allowed_roots)
            .field("manifest", &self.manifest)
            .field("environment", &self.environment)
            .field("write_tools_enabled", &self.write_tools_enabled)
            .field("receipt_store", &self.receipt_store)
            .field("offline_scratch_root", &self.offline_scratch_root)
            .field("offline_expected_db_release", &self.offline_expected_db_release)
            .field("runner", &self.runner.as_ref().map(|_| "<injected>"))
            .field("pio_core_dir", &self.pio_core_dir)
            .finish()
    }
}

impl Default for Services {
    /// 默认视为「自检通过、无 manifest」——便于单测与纯传输层复用。
    /// 真实启动走 `boot()`，由它显式设置 manifest / environment / write_tools_enabled。
    fn default() -> Services {
        Services {
            db: ioc_db::DbIndex::default(),
            allowed_roots: Vec::new(),
            manifest: None,
            environment: ioc_env::Environment::default(),
            write_tools_enabled: true,
            apply_verified_write: false,
            receipt_store: ioc_txn::ReceiptStore::new(),
            offline_scratch_root: None,
            offline_expected_db_release: None,
            runner: None,
            pio_core_dir: None,
        }
    }
}

impl Services {
    pub fn new(db: ioc_db::DbIndex, allowed_roots: Vec<PathBuf>) -> Services {
        Services {
            db,
            allowed_roots,
            ..Services::default()
        }
    }

    /// 纯离线构造：DB 为空索引（跨外设规则不依赖 DB）。
    pub fn offline(allowed_roots: Vec<PathBuf>) -> Services {
        Services {
            db: ioc_db::DbIndex::default(),
            allowed_roots,
            ..Services::default()
        }
    }

    /// Whether the write gate blocks plan/apply/rollback (generation is always absent).
    pub fn writes_blocked(&self) -> bool {
        !self.write_tools_enabled
    }

    /// 八工具统一入口：失败时折成 16 键错误信封（**不 panic、不假装成功**）。
    pub fn dispatch(&self, tool: Tool, args: Value) -> Envelope {
        let result: Result<Envelope, ServiceError> = match tool {
            Tool::InspectIoc => {
                InspectArgs::from_json(&args).and_then(|a| inspect::inspect_ioc(self, &a))
            }
            Tool::ValidateIoc => {
                ValidateArgs::from_json(&args).and_then(|a| validate::validate_ioc(self, &a))
            }
            Tool::EnvProbe => env_probe::env_probe(self),
            // Reject both unavailable capabilities before environment/argument checks.
            // This also covers an otherwise fully configured, authorized installation.
            Tool::GenerateProject | Tool::GenerateOffline => {
                Ok(generate::unavailable(tool))
            }
            Tool::PlanChanges | Tool::ApplyChanges | Tool::RollbackIoc => {
                if self.writes_blocked() {
                    Err(write_gate_error(tool))
                } else {
                    match tool {
                        Tool::PlanChanges => Ok(plan::plan_changes(self, &args)),
                        Tool::ApplyChanges => Ok(apply::apply_changes(self, &args)),
                        Tool::RollbackIoc => Ok(rollback::rollback_ioc(self, &args)),
                        _ => unreachable!("only the preceding three tools enter this branch"),
                    }
                }
            }
        };
        result.unwrap_or_else(|e| e.to_envelope(tool))
    }
}

/// 启动自检闸的统一错误（既有 `E_ENV_MISSING` 映射；不新增 `ServiceError` 变体）。
fn write_gate_error(tool: Tool) -> ServiceError {
    ServiceError::EnvGateFailed(format!(
        "{}: 启动前置未通过（env_probe / receipt.selfcheck / DB 装载 NOT RUN），写工具已禁用；只读工具仍可用",
        tool.name()
    ))
}

/// service 层统一错误（映射到契约业务码）。
#[derive(Debug, Error, Clone)]
pub enum ServiceError {
    #[error("path forbidden: {0}")]
    PathForbidden(ioc_core::guard::PathForbidden),
    #[error("io error: {0}")]
    Io(String),
    #[error("bad type: {0}")]
    BadType(String),
    #[error("bad value: {0}")]
    BadValue(String),
    #[error("missing argument: {0}")]
    MissingArgument(String),
    #[error("unknown parameter: {0}")]
    UnknownParam(String),
    #[error("output already exists: {0}")]
    OutputExists(String),
    #[error("environment missing: {0}")]
    EnvMissing(String),
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),
    #[error("env manifest missing: {0}")]
    EnvManifestMissing(String),
    #[error("boot selfcheck failed: {0}")]
    EnvGateFailed(String),
    #[error("db version drift: {0}")]
    DbVersionDrift(String),
    #[error("parse error: {0}")]
    Parse(String),
}

impl ServiceError {
    /// 映射到契约业务码。
    pub fn code(&self) -> Code {
        match self {
            ServiceError::PathForbidden(_) => Code::EPathForbidden,
            ServiceError::Io(_) => Code::EPathNotFound,
            ServiceError::BadType(_) => Code::EArgBadType,
            ServiceError::BadValue(_) => Code::EArgBadValue,
            ServiceError::MissingArgument(_) => Code::EArgMissingArgument,
            ServiceError::UnknownParam(_) => Code::EArgUnknownParam,
            ServiceError::OutputExists(_) => Code::EConfOutputExists,
            ServiceError::BackendUnavailable(_) => Code::EEnvBackendUnavailable,
            ServiceError::EnvManifestMissing(_)
            | ServiceError::EnvMissing(_)
            | ServiceError::EnvGateFailed(_) => Code::EEnvMissing,
            ServiceError::DbVersionDrift(_) => Code::EDbVersionDrift,
            ServiceError::Parse(_) => Code::ECfgCorrupt,
        }
    }

    /// 折成 16 键错误信封（`launches=0`，`details` 带定位信息）。
    pub fn to_envelope(&self, tool: Tool) -> Envelope {
        let code = self.code();
        let message = self.to_string();
        let mut envelope = Envelope::from_code_issues(
            code,
            vec![Issue::new(
                code,
                Severity::Error,
                None::<String>,
                message.clone(),
            )],
            tool,
        )
        .with_message(message)
        .with_launches(0);
        if let ServiceError::PathForbidden(forbidden) = self {
            envelope = envelope
                .with_detail(
                    "path",
                    json!(forbidden.path.to_string_lossy().replace('\\', "/")),
                )
                .with_detail("reason", json!(forbidden.reason))
                .with_detail(
                    "allowed_roots",
                    json!(forbidden
                        .roots
                        .iter()
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                        .collect::<Vec<_>>()),
                );
        }
        envelope
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_is_unavailable_before_any_argument_or_environment_check() {
        use crate::r5_test_support as support;
        use std::sync::Arc;
        struct NoLaunch;
        impl CubeMxRunner for NoLaunch {
            fn run_script(&self, _: &RunRequest<'_>) -> Result<RunOutcome, RunError> {
                panic!("unavailable generation must never invoke a runner")
            }
        }
        let root = support::temp_project("public-generation-disabled");
        let input = root.join("synthetic.ioc");
        support::write_canonical_ioc(&input);
        let output = root.join("existing-output");
        let scratch = root.join("scratch");
        std::fs::create_dir(&output).unwrap();
        std::fs::write(output.join("keep.txt"), "independent test sentinel").unwrap();
        std::fs::create_dir(&scratch).unwrap();
        let before = support::snapshot(&root);
        let mut svc = Services::offline(vec![root.clone()]);
        svc.runner = Some(Arc::new(NoLaunch));
        svc.offline_scratch_root = Some(scratch);
        svc.offline_expected_db_release = Some("synthetic-release".into());
        let project_args = json!({
            "ioc_path": input.to_string_lossy(),
            "output_dir": output.to_string_lossy(),
            "force": true
        });
        let mut offline_args = project_args.clone();
        offline_args["layout"] = json!("flat");
        offline_args["with_firmware"] = json!(true);
        let absent_args = json!({
            "ioc_path": root.join("absent.ioc").to_string_lossy(),
            "output_dir": root.join("absent-output").to_string_lossy(),
            "layout": "ide"
        });
        for enabled in [true, false] {
            svc.write_tools_enabled = enabled;
            for args in [
                json!({}), json!(null), project_args.clone(), offline_args.clone(),
                absent_args.clone(),
            ] {
                for tool in [Tool::GenerateProject, Tool::GenerateOffline] {
                    let envelope = svc.dispatch(tool, args.clone());
                    assert_eq!(envelope.exit_code(), 1);
                    let response = envelope.to_json();
                    assert_eq!(response.as_object().unwrap().len(), 16);
                    assert_eq!(response["code"], "E_ENV_BACKEND_UNAVAILABLE");
                    assert_eq!(response["details"]["reason"], "license_clearance_required");
                    assert_eq!(response["data"]["available"], false);
                    assert_eq!(response["ok"], false);
                    assert_eq!(response["tool"], tool.name());
                    assert_eq!(response["judgement"], "not_applicable");
                    assert_eq!(response["launches"], 0);
                    assert_eq!(response["artifacts"]["files"], json!([]));
                    assert_eq!(response["receipt"], json!(null));
                    assert!(response["data"].get("disclosures").is_none());
                    if tool == Tool::GenerateOffline {
                        assert_eq!(response["data"]["engine"], "rust");
                    }
                }
                let direct = generate_project(&svc, &args).to_json();
                assert_eq!(direct, svc.dispatch(Tool::GenerateProject, args).to_json());
            }
            assert_eq!(support::snapshot(&root), before);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn env_probe_without_manifest_is_env_missing() {
        let svc = Services::offline(vec![PathBuf::from(".")]);
        let json = svc.dispatch(Tool::EnvProbe, json!({})).to_json();
        assert_eq!(json["code"], json!("E_ENV_MISSING"));
        assert_eq!(json["launches"], json!(0));
    }

    #[test]
    fn write_tools_blocked_when_selfcheck_failed_but_readonly_still_works() {
        let mut svc = Services::offline(vec![PathBuf::from(".")]);
        svc.write_tools_enabled = false;
        for tool in [Tool::PlanChanges, Tool::ApplyChanges, Tool::RollbackIoc] {
            let response = svc.dispatch(tool, json!({})).to_json();
            assert_eq!(response["code"], "E_ENV_MISSING", "{}", tool.name());
            assert_eq!(response["launches"], 0);
        }
        assert!(svc.writes_blocked());
        assert_eq!(svc.dispatch(Tool::EnvProbe, json!({})).to_json()["code"], "E_ENV_MISSING");
    }

    /// R5：`plan_changes` 已从「后端不可用」变成真实分支（写工具闸之后）。
    #[test]
    fn dispatch_plan_changes_publishes_a_plan() {
        use crate::r5_test_support as support;
        let root = support::temp_project("dispatch-plan");
        let ioc = root.join("a.ioc");
        support::write_canonical_ioc(&ioc);
        let svc = Services::offline(vec![root.clone()]);
        let json = svc
            .dispatch(
                Tool::PlanChanges,
                json!({
                    "ioc_path": ioc.to_string_lossy(),
                    "changes": support::sample_changes(),
                }),
            )
            .to_json();
        assert_eq!(json.as_object().unwrap().len(), 16);
        assert_eq!(json["ok"], json!(true), "{json}");
        assert_eq!(json["code"], json!("OK"));
        assert_eq!(json["tool"], json!("plan_changes"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["receipt"], json!(null));
        assert_eq!(json["data"]["plan"]["plan_id"].as_str().unwrap().len(), 12);
        assert!(root.join(".iocmcp").join("plans").is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// R5：`apply_changes` 走真实分支并完成写盘事务（Windows x64 有已验证的工程锁）。
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn dispatch_apply_changes_registers_the_transaction() {
        use crate::r5_test_support as support;
        let root = support::temp_project("dispatch-apply");
        let ioc = root.join("a.ioc");
        let bytes = support::write_canonical_ioc(&ioc);
        let sha = ioc_core::sha256::sha256_hex(&bytes);
        let svc = Services::offline(vec![root.clone()]);
        let plan = svc
            .dispatch(
                Tool::PlanChanges,
                json!({
                    "ioc_path": ioc.to_string_lossy(),
                    "changes": support::sample_changes(),
                }),
            )
            .to_json();
        assert_eq!(plan["code"], json!("OK"), "{plan}");
        let plan_data = plan["data"]["plan"].clone();
        let json = svc
            .dispatch(
                Tool::ApplyChanges,
                json!({
                    "ioc_path": ioc.to_string_lossy(),
                    "plan": plan_data,
                    "human_ack_id": "ack-dispatch",
                    "expected_sha256": sha,
                }),
            )
            .to_json();
        assert_eq!(json.as_object().unwrap().len(), 16);
        assert_eq!(json["ok"], json!(true), "{json}");
        assert_eq!(json["code"], json!("OK_NOOP"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["details"]["plan_store"]["state"], json!("fresh"));
        assert!(json["receipt"].is_object());
        assert_eq!(std::fs::read(&ioc).unwrap(), bytes, "本批不改变目标字节");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn error_codes_map_to_contract() {
        assert_eq!(ServiceError::BadType("x".into()).code(), Code::EArgBadType);
        assert_eq!(ServiceError::BadValue("x".into()).code(), Code::EArgBadValue);
        assert_eq!(
            ServiceError::BackendUnavailable("x".into()).code(),
            Code::EEnvBackendUnavailable
        );
        assert_eq!(ServiceError::Io("x".into()).code(), Code::EPathNotFound);
        assert_eq!(ServiceError::Parse("x".into()).code(), Code::ECfgCorrupt);
    }

    #[test]
    fn error_envelope_has_sixteen_keys_and_zero_launches() {
        let env = ServiceError::BackendUnavailable("x".into()).to_envelope(Tool::EnvProbe);
        let json = env.to_json();
        assert_eq!(json.as_object().unwrap().len(), 16);
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["judgement"], json!("not_applicable"));
    }
}
