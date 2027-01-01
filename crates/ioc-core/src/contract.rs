//! 契约运行时视图（D5 / T-R3-01）——`contract.toml` → `build.rs` 生成。
//!
//! 本文件只放**手写**的类型与访问器；`enum Code`、`CODE_META`、`ALL_RULES`、
//! `CORE_RULES` 由 `build.rs` 从 `contract.toml` 生成到 `OUT_DIR/contract_gen.rs`。
//! 单一来源，禁止在别处重复枚举（消除 Python 侧「双读漂移」）。
//!
//! 口径（ARCH §10.4 / 边界 §2.4）：
//! - 4 状态码 + 28 业务码 + 2 `never_emitted`（禁发）= 34；
//! - 20 条规则（13 核心 + 7 补充，11 error / 7 warn / 2 info）；
//! - `rules()` 暴露 20 全量，`core_rules()` 暴露 13 核心。

use crate::Severity;

/// 码"在回答谁的问题"：决定 `ok=false` 时 `judgement` 是 `fail` 还是 `not_applicable`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum About {
    /// 文件里的配置有问题 ⇒ `judgement = fail`。
    Config,
    /// 这次请求 / 环境本身不成立 ⇒ `judgement = not_applicable`。
    Call,
    /// 状态码占位（`ok=true` 时 `judgement` 不看 `about`）。
    Internal,
}

/// 单个契约码的元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeMeta {
    pub id: &'static str,
    pub about: About,
    pub retryable: bool,
    pub needs_human: bool,
    pub never_emitted: bool,
    /// 该码可能携带的 `detail_code` 闭集（= 引用它的规则 id）。
    pub detail_codes: &'static [&'static str],
    pub desc_zh: &'static str,
}

/// G5b 投影诊断细码闭集（ARCH §10.10.4）。
///
/// 与 [`CodeMeta::detail_codes`] **不是同一个概念**：那个是“引用某个业务码的已知
/// rule id 闭集”，本枚举是“**无业务码的 warn 级诊断标识**”闭集。两者不互相校验，
/// 也不得混用。闭集外取值在类型上不可构造（不是自由字符串）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProjectionDetailCode {
    /// `*_Modes.xml` 缺失 / 不可读 ⇒ 该在用 IP 的值域从未被判定（warn）。
    ModesXmlMissing,
    /// `RCC.*` 键既不在 `CLOCK_INPUT_KEYS` 白名单，也不匹配派生形态（warn）。
    ClockKeyUnclassified,
    /// plan 变更命中契约 §8.3 表 B：只披露、不阻断（warn）。
    UnverifiedWrite,
}

impl ProjectionDetailCode {
    /// 闭集全量（顺序稳定；`ALL.len()` 就是闭集大小）。
    pub const ALL: [ProjectionDetailCode; 3] = [
        ProjectionDetailCode::ModesXmlMissing,
        ProjectionDetailCode::ClockKeyUnclassified,
        ProjectionDetailCode::UnverifiedWrite,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ProjectionDetailCode::ModesXmlMissing => "modes_xml_missing",
            ProjectionDetailCode::ClockKeyUnclassified => "clock_key_unclassified",
            ProjectionDetailCode::UnverifiedWrite => "unverified_write",
        }
    }

    /// 闭集解析；闭集外返回 `None`（调用方不得自行兜一个默认值）。
    pub fn from_str(raw: &str) -> Option<ProjectionDetailCode> {
        ProjectionDetailCode::ALL
            .into_iter()
            .find(|code| code.as_str() == raw)
    }
}

/// 规则元数据（ARCH §10.4：补 `retryable` / `needs_human` / `core`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub level: Severity,
    pub code: Option<Code>,
    pub retryable: bool,
    pub needs_human: bool,
    /// `true` = 架构 §5.3 的 13 条核心跨外设规则。
    pub core: bool,
}

// 生成：enum Code / CODE_META / ALL_RULES / CORE_RULES / *_COUNT 常量。
include!(concat!(env!("OUT_DIR"), "/contract_gen.rs"));

impl Code {
    pub fn about(self) -> About {
        self.meta().about
    }

    /// 是否可重试（仅 `error` 级码有意义）。
    pub fn retryable(self) -> bool {
        self.meta().retryable
    }

    /// 是否必须人工介入（与 `retryable` 互斥）。
    pub fn needs_human(self) -> bool {
        self.meta().needs_human
    }
}

/// 按字面码反查（`OK` / `E_SEM_...`）。
pub fn code(id: &str) -> Option<Code> {
    Code::from_id(id)
}

/// 取码元数据。
pub fn code_meta(value: Code) -> &'static CodeMeta {
    value.meta()
}

/// 全量 20 条规则（11 error / 7 warn / 2 info）。
pub fn rules() -> &'static [RuleMeta] {
    &ALL_RULES
}

/// 13 条核心跨外设规则（`RuleMeta.core == true`）。
pub fn core_rules() -> &'static [RuleMeta] {
    &CORE_RULES
}

/// 按 id 取规则元数据。
pub fn rule(id: &str) -> Option<&'static RuleMeta> {
    ALL_RULES.iter().find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_counts_match_contract() {
        assert_eq!(Code::ALL.len(), 37);
        assert_eq!(STATUS_CODE_COUNT, 4);
        assert_eq!(BUSINESS_CODE_COUNT, 31);
        assert_eq!(NEVER_EMITTED_CODE_COUNT, 2);
        assert_eq!(CODE_META.len(), 37);
    }

    #[test]
    fn status_codes_are_ok_and_business_codes_are_not() {
        for c in [
            Code::Ok,
            Code::OkNoop,
            Code::OkAccepted,
            Code::OkInProgress,
        ] {
            assert!(c.is_status());
            assert!(c.is_ok());
            assert!(!c.retryable());
        }
        assert!(!Code::ESemCrossRefDangling.is_ok());
        assert!(Code::ESemCrossRefDangling.needs_human());
        assert_eq!(Code::ESemCrossRefDangling.about(), About::Config);
    }

    #[test]
    fn never_emitted_codes_are_exactly_two() {
        let never: Vec<&str> = Code::ALL
            .iter()
            .filter(|c| c.is_never_emitted())
            .map(|c| c.id())
            .collect();
        assert_eq!(never, vec!["E_ARG_TOKEN_ORDER", "E_SEM_CLOCK_HANG_RISK"]);
    }

    #[test]
    fn id_roundtrip_for_all_codes() {
        for c in Code::ALL {
            assert_eq!(Code::from_id(c.id()), Some(c));
        }
        assert_eq!(Code::from_id("E_NOT_A_CODE"), None);
        assert_eq!(Code::from_id("OK").map(|c| c.id()), Some("OK"));
    }

    #[test]
    fn rule_counts_are_20_and_13() {
        assert_eq!(rules().len(), 20);
        assert_eq!(core_rules().len(), 13);
        assert_eq!(rules().iter().filter(|r| r.core).count(), 13);
        assert_eq!(
            rules().iter().filter(|r| r.level == Severity::Error).count(),
            11
        );
        assert_eq!(
            rules().iter().filter(|r| r.level == Severity::Warn).count(),
            7
        );
        assert_eq!(
            rules().iter().filter(|r| r.level == Severity::Info).count(),
            2
        );
    }

    #[test]
    fn rule_disposition_matches_oracle_distribution() {
        let retryable: Vec<&str> = rules()
            .iter()
            .filter(|r| r.retryable)
            .map(|r| r.id)
            .collect();
        assert_eq!(retryable, vec!["pin_dead_param", "dead_key"]);
        assert_eq!(rules().iter().filter(|r| r.needs_human).count(), 9);
    }

    #[test]
    fn every_error_rule_has_a_code_and_warn_info_do_not() {
        for r in rules() {
            match r.level {
                Severity::Error => assert!(r.code.is_some(), "{} must carry a code", r.id),
                _ => assert!(r.code.is_none(), "{} (warn/info) must not carry a code", r.id),
            }
        }
    }

    #[test]
    fn detail_codes_reference_known_rules() {
        for meta in &CODE_META {
            for detail in meta.detail_codes {
                assert!(rule(detail).is_some(), "unknown detail rule: {detail}");
            }
        }
        let dangling = code("E_SEM_CROSS_REF_DANGLING").unwrap();
        assert!(dangling.meta().detail_codes.contains(&"dangling_trigger"));
    }

    #[test]
    fn projection_detail_codes_are_a_three_value_closed_set() {
        assert_eq!(ProjectionDetailCode::ALL.len(), 3);
        assert_eq!(
            ProjectionDetailCode::ALL.map(ProjectionDetailCode::as_str),
            ["modes_xml_missing", "clock_key_unclassified", "unverified_write"]
        );
        for code in ProjectionDetailCode::ALL {
            assert_eq!(ProjectionDetailCode::from_str(code.as_str()), Some(code));
        }
        // 闭集外不是“默认值”，是 None（调用方不得兜底成某个成员）
        assert_eq!(ProjectionDetailCode::from_str("unverified_write"), Some(ProjectionDetailCode::UnverifiedWrite));
        assert_eq!(ProjectionDetailCode::from_str(""), None);
    }
}
