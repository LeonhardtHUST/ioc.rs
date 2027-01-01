//! 信封（D5 / T-R3-02）——16 键固定顺序、四态 judgement、派生字段无 setter。
//!
//! | `ok` | `about` | `judgement` | 附加约束 |
//! |---|---|---|---|
//! | `false` | `config` | `fail` | — |
//! | `false` | `call` | `not_applicable` | — |
//! | 受理态（`OK_ACCEPTED` / `OK_IN_PROGRESS`） | — | `not_applicable` | `message` 含「ok=true 只表示」 |
//! | `true`（`OK` / `OK_NOOP`） | — | `pass` / `pass_with_warnings` | 有 warn issue ⇒ with_warnings |

use crate::contract::{About, Code, ProjectionDetailCode};
use crate::{Severity};
use serde_json::{json, Map, Value};
use std::path::PathBuf;

/// judgement 四态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Judgement {
    Pass,
    PassWithWarnings,
    Fail,
    NotApplicable,
}

impl Judgement {
    pub fn as_str(self) -> &'static str {
        match self {
            Judgement::Pass => "pass",
            Judgement::PassWithWarnings => "pass_with_warnings",
            Judgement::Fail => "fail",
            Judgement::NotApplicable => "not_applicable",
        }
    }
}

/// 八个 MCP 工具。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tool {
    InspectIoc,
    PlanChanges,
    ApplyChanges,
    ValidateIoc,
    GenerateProject,
    RollbackIoc,
    GenerateOffline,
    EnvProbe,
}

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Tool::InspectIoc => "inspect_ioc",
            Tool::PlanChanges => "plan_changes",
            Tool::ApplyChanges => "apply_changes",
            Tool::ValidateIoc => "validate_ioc",
            Tool::GenerateProject => "generate_project",
            Tool::RollbackIoc => "rollback_ioc",
            Tool::GenerateOffline => "generate_offline",
            Tool::EnvProbe => "env_probe",
        }
    }

    pub const ALL: [Tool; 8] = [
        Tool::InspectIoc,
        Tool::PlanChanges,
        Tool::ApplyChanges,
        Tool::ValidateIoc,
        Tool::GenerateProject,
        Tool::RollbackIoc,
        Tool::GenerateOffline,
        Tool::EnvProbe,
    ];

    pub fn from_name(name: &str) -> Option<Tool> {
        Tool::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// 一条发现。
///
/// 兼容：不带诊断元数据的发现序列化**保持不变**（字段与顺序不变）；`level` /
/// `detail_code` / `target` 只在带诊断时追加，且 `severity=warn` 时 `code=None`
/// （由 [`Issue::projection_warn`] 与 [`Issue::with_projection_detail`] 保证）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub code: Option<Code>,
    pub severity: Severity,
    pub rule: Option<String>,
    pub message: String,
    pub detail_code: Option<ProjectionDetailCode>,
    pub target: Option<String>,
}

impl Issue {
    pub fn new(
        code: impl Into<Option<Code>>,
        severity: Severity,
        rule: impl Into<Option<String>>,
        message: impl Into<String>,
    ) -> Issue {
        Issue {
            code: code.into(),
            severity,
            rule: rule.into(),
            message: message.into(),
            detail_code: None,
            target: None,
        }
    }

    /// 构造一条**无业务码的 warn 级投影诊断**（`severity=warn` ⇒ `code=None`）。
    ///
    /// `detail_code` 用闭集类型入参：闭集外取值在类型上不可构造，不存在“自由字符串”。
    pub fn projection_warn(
        detail_code: ProjectionDetailCode,
        target: impl Into<String>,
        message: impl Into<String>,
    ) -> Issue {
        Issue {
            code: None,
            severity: Severity::Warn,
            rule: None,
            message: message.into(),
            detail_code: Some(detail_code),
            target: Some(target.into()),
        }
    }

    /// 给既有发现附加投影诊断元数据；**要求 `severity=warn` 且无业务码**。
    ///
    /// 返回 `Err(self)` 而不是 panic/静默覆盖：把“warn 级不得带码”这条契约约束
    /// 放在类型层能到达的最近处，调用方必须处理失败分支。
    pub fn with_projection_detail(
        mut self,
        detail_code: ProjectionDetailCode,
        target: impl Into<String>,
    ) -> Result<Issue, Issue> {
        if self.severity != Severity::Warn || self.code.is_some() {
            return Err(self);
        }
        self.detail_code = Some(detail_code);
        self.target = Some(target.into());
        Ok(self)
    }

    pub fn level(&self) -> &'static str {
        self.severity.as_str()
    }

    fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("code".to_string(), json!(self.code.map(|c| c.id())));
        map.insert("severity".to_string(), json!(self.severity.as_str()));
        map.insert("rule".to_string(), json!(self.rule));
        map.insert("message".to_string(), json!(self.message));
        // 新字段仅在存在时出现：不带诊断的发现保持旧序列化逐字节不变。
        if self.detail_code.is_some() || self.target.is_some() {
            map.insert("level".to_string(), json!(self.level()));
        }
        if let Some(detail_code) = self.detail_code {
            map.insert("detail_code".to_string(), json!(detail_code.as_str()));
        }
        if let Some(target) = &self.target {
            map.insert("target".to_string(), json!(target));
        }
        Value::Object(map)
    }
}

/// 产物清单（`deep=true` 写副本等计入此处）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Artifacts {
    pub files: Vec<PathBuf>,
}

/// 回执（`receipt_sha256` 登记必填，B5 接入）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub receipt_sha256: String,
    pub cache_key: String,
}

pub const DISCLOSURE_STEM: &str = "ok=true 只表示";

/// 16 键信封。字段私有，派生字段无 setter。
#[derive(Debug, Clone)]
pub struct Envelope {
    // 1..16 固定顺序（`to_json_bytes` 按此插入，序列化保序）
    ok: bool,
    code: Code,
    retryable: bool,
    needs_human: bool,
    tool: Tool,
    judgement: Judgement,
    elapsed_s: f64,
    launches: u32,
    message: String,
    details: Map<String, Value>,
    suggestions: Vec<String>,
    data: Map<String, Value>,
    issues: Vec<Issue>,
    artifacts: Artifacts,
    receipt: Option<Receipt>,
    notes: Vec<String>,
}

impl Envelope {
    /// 由 `code + issues` 派生全部裁决字段。
    pub fn from_code_issues(code: Code, issues: Vec<Issue>, tool: Tool) -> Envelope {
        let ok = code.is_ok();
        let retryable = code.retryable();
        let needs_human = code.needs_human();
        let judgement = derive_judgement(code, &issues);
        let mut message = code.meta().desc_zh.to_string();
        if matches!(code, Code::OkAccepted | Code::OkInProgress) && !message.contains(DISCLOSURE_STEM)
        {
            message = format!("{DISCLOSURE_STEM}已受理，结果须轮询 job_id 获取：{message}");
        }
        Envelope {
            ok,
            code,
            retryable,
            needs_human,
            tool,
            judgement,
            elapsed_s: 0.0,
            launches: 0,
            message,
            details: Map::new(),
            suggestions: Vec::new(),
            data: Map::new(),
            issues,
            artifacts: Artifacts::default(),
            receipt: None,
            notes: Vec::new(),
        }
    }

    // ---- 只读 getter（派生字段无 setter）----
    pub fn ok(&self) -> bool {
        self.ok
    }

    pub fn code(&self) -> Code {
        self.code
    }

    pub fn retryable(&self) -> bool {
        self.retryable
    }

    pub fn needs_human(&self) -> bool {
        self.needs_human
    }

    pub fn tool(&self) -> Tool {
        self.tool
    }

    pub fn judgement(&self) -> Judgement {
        self.judgement
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn issues(&self) -> &[Issue] {
        &self.issues
    }

    pub fn exit_code(&self) -> i32 {
        if self.ok {
            0
        } else {
            1
        }
    }

    // ---- 构建器（设置非派生字段；派生字段仍不可改）----
    pub fn with_message(mut self, message: impl Into<String>) -> Envelope {
        self.message = message.into();
        self
    }

    pub fn with_elapsed_s(mut self, elapsed_s: f64) -> Envelope {
        self.elapsed_s = elapsed_s;
        self
    }

    pub fn with_launches(mut self, launches: u32) -> Envelope {
        self.launches = launches;
        self
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: Value) -> Envelope {
        self.details.insert(key.into(), value);
        self
    }

    pub fn with_data(mut self, key: impl Into<String>, value: Value) -> Envelope {
        self.data.insert(key.into(), value);
        self
    }

    pub fn with_suggestion(mut self, suggestion: impl Into<String>) -> Envelope {
        self.suggestions.push(suggestion.into());
        self
    }

    pub fn with_artifacts(mut self, files: Vec<PathBuf>) -> Envelope {
        self.artifacts = Artifacts { files };
        self
    }

    pub fn with_receipt(mut self, receipt: Receipt) -> Envelope {
        self.receipt = Some(receipt);
        self
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Envelope {
        self.notes.push(note.into());
        self
    }

    /// 序列化为 16 键 JSON（键顺序固定，`serde_json` 已开 `preserve_order`）。
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.to_json()).unwrap_or_default()
    }

    /// 16 键的 `serde_json::Value`（供 MCP `tools/call` 结果复用）。
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("ok".to_string(), json!(self.ok));
        map.insert("code".to_string(), json!(self.code.id()));
        map.insert("retryable".to_string(), json!(self.retryable));
        map.insert("needs_human".to_string(), json!(self.needs_human));
        map.insert("tool".to_string(), json!(self.tool.name()));
        map.insert("judgement".to_string(), json!(self.judgement.as_str()));
        map.insert("elapsed_s".to_string(), json!(self.elapsed_s));
        map.insert("launches".to_string(), json!(self.launches));
        map.insert("message".to_string(), json!(self.message));
        map.insert("details".to_string(), Value::Object(self.details.clone()));
        map.insert("suggestions".to_string(), json!(self.suggestions));
        map.insert("data".to_string(), Value::Object(self.data.clone()));
        map.insert(
            "issues".to_string(),
            Value::Array(self.issues.iter().map(Issue::to_json).collect()),
        );
        map.insert(
            "artifacts".to_string(),
            json!({
                "files": self
                    .artifacts
                    .files
                    .iter()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .collect::<Vec<_>>(),
            }),
        );
        map.insert(
            "receipt".to_string(),
            match &self.receipt {
                Some(r) => json!({
                    "receipt_sha256": r.receipt_sha256,
                    "cache_key": r.cache_key,
                }),
                None => Value::Null,
            },
        );
        map.insert("notes".to_string(), json!(self.notes));
        Value::Object(map)
    }
}

/// 四态 judgement 派生（唯一实现）。
pub fn derive_judgement(code: Code, issues: &[Issue]) -> Judgement {
    if code.is_status() {
        // 受理态：已受理但未完成 ⇒ not_applicable（轮询不是错误）。
        if matches!(code, Code::OkAccepted | Code::OkInProgress) {
            return Judgement::NotApplicable;
        }
        // 终态 OK / OK_NOOP：有 warn 则 pass_with_warnings。
        if issues.iter().any(|i| i.severity == Severity::Warn) {
            return Judgement::PassWithWarnings;
        }
        return Judgement::Pass;
    }
    match code.about() {
        About::Config => Judgement::Fail,
        // `call` / `internal` ⇒ 不是配置结论。
        _ => Judgement::NotApplicable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::ProjectionDetailCode;

    fn envelope(code: Code, issues: Vec<Issue>) -> Envelope {
        Envelope::from_code_issues(code, issues, Tool::InspectIoc)
    }

    #[test]
    fn sixteen_keys_in_fixed_order() {
        let json = envelope(Code::Ok, vec![]).to_json();
        let keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "ok", "code", "retryable", "needs_human", "tool", "judgement", "elapsed_s",
                "launches", "message", "details", "suggestions", "data", "issues", "artifacts",
                "receipt", "notes",
            ]
        );
        assert_eq!(keys.len(), 16);
    }

    #[test]
    fn four_state_judgement_matrix() {
        // (1) ok=false + about=config ⇒ fail
        let e = envelope(Code::ESemCrossRefDangling, vec![]);
        assert!(!e.ok());
        assert_eq!(e.judgement(), Judgement::Fail);
        assert_eq!(e.exit_code(), 1);

        // (2) ok=false + about=call ⇒ not_applicable
        let e = envelope(Code::EPathNotFound, vec![]);
        assert!(!e.ok());
        assert_eq!(e.judgement(), Judgement::NotApplicable);

        // (3) 受理态 ⇒ not_applicable 且 message 含披露语
        let e = envelope(Code::OkAccepted, vec![]);
        assert!(e.ok());
        assert_eq!(e.judgement(), Judgement::NotApplicable);
        assert!(e.message().contains(DISCLOSURE_STEM), "{}", e.message());

        // (4) 通过态
        let e = envelope(Code::Ok, vec![]);
        assert_eq!(e.judgement(), Judgement::Pass);
        assert_eq!(e.exit_code(), 0);
    }

    #[test]
    fn pass_with_warnings_when_warn_issue_present() {
        let warn = Issue::new(
            Code::EArgDeadKey,
            Severity::Warn,
            Some("pin_not_indexed".to_string()),
            "warn only",
        );
        let e = envelope(Code::Ok, vec![warn]);
        assert_eq!(e.judgement(), Judgement::PassWithWarnings);
        assert_eq!(e.exit_code(), 0);
    }

    #[test]
    fn derived_fields_follow_code_not_setter() {
        // 派生字段随 code 变化，且无 setter（只能通过 code 间接决定）。
        let dangling = envelope(Code::ESemCrossRefDangling, vec![]);
        assert_eq!(dangling.retryable(), false);
        assert_eq!(dangling.needs_human(), true);

        let dead = envelope(Code::EArgDeadKey, vec![]);
        assert_eq!(dead.retryable(), true);
        assert_eq!(dead.needs_human(), false);

        let ok = envelope(Code::Ok, vec![]);
        assert_eq!(ok.retryable(), false);
        assert_eq!(ok.needs_human(), false);
    }

    #[test]
    fn exit_code_is_0_if_ok_else_1() {
        for code in Code::ALL {
            let e = envelope(code, vec![]);
            assert_eq!(e.exit_code(), if code.is_ok() { 0 } else { 1 }, "{}", code.id());
        }
    }

    #[test]
    fn plain_issue_serialization_is_unchanged() {
        let issue = Issue::new(
            Code::EArgDeadKey,
            Severity::Error,
            Some("dead_key".to_string()),
            "boom",
        );
        let json = issue.to_json();
        let keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["code", "severity", "rule", "message"]);
        assert!(json.get("level").is_none());
        assert!(json.get("detail_code").is_none());
        assert!(json.get("target").is_none());
    }

    #[test]
    fn projection_diagnostic_carries_level_detail_code_and_target() {
        let issue = Issue::projection_warn(
            ProjectionDetailCode::ModesXmlMissing,
            "ADC1",
            "ADC-v1_Modes.xml 缺失",
        );
        assert_eq!(issue.code, None);
        assert_eq!(issue.severity, Severity::Warn);
        let e = envelope(Code::Ok, vec![issue]);
        let json = e.to_json();
        assert_eq!(json["judgement"], json!("pass_with_warnings"));
        let item = &json["issues"][0];
        assert_eq!(item["level"], json!("warn"));
        assert_eq!(item["severity"], json!("warn"));
        assert_eq!(item["code"], Value::Null);
        assert_eq!(item["detail_code"], json!("modes_xml_missing"));
        assert_eq!(item["target"], json!("ADC1"));
    }

    #[test]
    fn with_projection_detail_rejects_coded_or_non_warn_issue() {
        let coded = Issue::new(
            Code::EArgDeadKey,
            Severity::Warn,
            None::<String>,
            "warn with code",
        );
        assert!(
            coded
                .with_projection_detail(ProjectionDetailCode::ClockKeyUnclassified, "RCC.X")
                .is_err()
        );
        let error_level = Issue::new(None::<Code>, Severity::Error, None::<String>, "error");
        assert!(
            error_level
                .with_projection_detail(ProjectionDetailCode::ClockKeyUnclassified, "RCC.X")
                .is_err()
        );
        // 合规输入才落元数据
        let warned = Issue::new(None::<Code>, Severity::Warn, None::<String>, "warn");
        let tagged = warned
            .with_projection_detail(ProjectionDetailCode::ClockKeyUnclassified, "RCC.X")
            .expect("warn + 无码可附加投影诊断");
        let json = tagged.to_json();
        assert_eq!(json["detail_code"], json!("clock_key_unclassified"));
        assert_eq!(json["target"], json!("RCC.X"));
    }

    #[test]
    fn tool_names_and_all_eight() {
        assert_eq!(Tool::ALL.len(), 8);
        let names: Vec<&str> = Tool::ALL.iter().map(|t| t.name()).collect();
        assert_eq!(
            names,
            vec![
                "inspect_ioc", "plan_changes", "apply_changes", "validate_ioc",
                "generate_project", "rollback_ioc", "generate_offline", "env_probe",
            ]
        );
        for t in Tool::ALL {
            assert_eq!(Tool::from_name(t.name()), Some(t));
        }
    }

    #[test]
    fn receipt_and_artifacts_serialize() {
        let e = envelope(Code::Ok, vec![])
            .with_artifacts(vec![PathBuf::from(r"D:\out\main.c")])
            .with_receipt(Receipt {
                receipt_sha256: "abc".to_string(),
                cache_key: "def".to_string(),
            });
        let json = e.to_json();
        assert_eq!(json["artifacts"]["files"][0], json!("D:/out/main.c"));
        assert_eq!(json["receipt"]["receipt_sha256"], json!("abc"));
        assert_eq!(json["tool"], json!("inspect_ioc"));
        assert_eq!(json["code"], json!("OK"));
    }
}
