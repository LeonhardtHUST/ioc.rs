//! `ioc-check` —— 13 条跨外设规则 + 值域/白名单 + 触发图（B2 / R2，G4 前半）。
//!
//! 门禁（G4 前半）：合法样本零 `error`（误报率零）、`--no-ipdb` 仍抓悬空触发
//! （M5）、`error` 阻断 / `warn` 不阻断 / `info` 仅披露。
//!
//! 默认 [`Tier::Static`]（C1 定案）；`Standard` 显式 opt-in 在 B5 接环境闸与共享锁。

pub mod rules;
pub mod severity;
pub mod tiers;
pub mod triggers;
pub mod whitelist;

pub use rules::Rule;
pub use severity::Severity;
pub use triggers::TriggerGraph;

use indexmap::IndexMap;
use ioc_core::{IocFile, ParameterIndex};
use ioc_db::DbIndex;
use std::collections::BTreeMap;
use thiserror::Error;

/// 校验层级；默认 `static`（C1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tier {
    #[default]
    Static,
    Standard,
}

/// 一条发现。`severity` / `code` 由 [`rules::classify`] 从元数据统一派生，
/// 不在各规则里手写，消除「双读漂移」。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub rule: &'static str,
    pub severity: Severity,
    pub key: String,
    pub message: String,
    pub code: Option<&'static str>,
}

impl Issue {
    pub fn new(rule: &'static str, key: impl Into<String>, message: impl Into<String>) -> Issue {
        let (severity, code) = rules::classify(rule);
        Issue {
            rule,
            severity,
            key: key.into(),
            message: message.into(),
            code,
        }
    }
}

/// 校验报告（ARCH §2.3 签名）。
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub issues: Vec<Issue>,
}

impl Report {
    pub fn errors(&self) -> Vec<&Issue> {
        self.issues.iter().filter(|i| i.severity.blocks()).collect()
    }

    pub fn warnings(&self) -> Vec<&Issue> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warn)
            .collect()
    }

    pub fn infos(&self) -> Vec<&Issue> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Info)
            .collect()
    }

    pub fn error_count(&self) -> usize {
        self.errors().len()
    }

    pub fn warn_count(&self) -> usize {
        self.warnings().len()
    }

    pub fn info_count(&self) -> usize {
        self.infos().len()
    }

    pub fn exit_code(&self) -> i32 {
        if self.error_count() == 0 {
            0
        } else {
            1
        }
    }

    pub fn has_rule(&self, rule: &str) -> bool {
        self.issues.iter().any(|i| i.rule == rule)
    }

    pub fn has_error_rule(&self, rule: &str) -> bool {
        self.issues
            .iter()
            .any(|i| i.rule == rule && i.severity == Severity::Error)
    }

    pub fn has_warn_rule(&self, rule: &str) -> bool {
        self.issues
            .iter()
            .any(|i| i.rule == rule && i.severity == Severity::Warn)
    }

    pub fn rule_ids(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self.issues.iter().map(|i| i.rule).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    pub fn codes(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self.issues.iter().filter_map(|i| i.code).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// 校验器内部的结构化模型（不对外暴露，避免与 `ioc-core` 的 `IocFile` 形成双模型）。
#[derive(Debug, Clone, Default)]
pub(crate) struct Model {
    pub props: IndexMap<String, String>,
    pub ip_entries: BTreeMap<usize, String>,
    pub pin_entries: BTreeMap<usize, String>,
    pub ip_nb: Option<usize>,
    pub pins_nb: Option<usize>,
    pub function_ips: Vec<String>,
    /// **D6**：按 `Mcu.IPNb` 截断后的生效外设集合。
    pub ip_set: Vec<String>,
    pub out_of_range: Vec<(usize, String)>,
}

fn parse_usize(value: &str) -> Option<usize> {
    value.trim().parse::<usize>().ok()
}

fn parse_i64(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    match stripped {
        Some(hex) => i64::from_str_radix(hex, 16).ok(),
        None => trimmed.parse::<i64>().ok(),
    }
}

/// `1-SystemClock_Config-RCC-false-HAL-false,...` → 各条目的 IP 列（第 3 段）。
fn decode_functionlist(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = item.split('-').collect();
        if parts.len() >= 3 && !parts[2].is_empty() {
            out.push(parts[2].to_string());
        }
    }
    out
}

impl Model {
    pub(crate) fn from_ioc(file: &IocFile) -> Model {
        let props: IndexMap<String, String> = file.entries.clone();

        // D6 / QA-B0B1 §2：生效外设集合必须按 Mcu.IPNb 截断。
        let params = ParameterIndex::from_ioc(file);
        let ip_set = params.in_use_ips();
        let out_of_range = params.out_of_range_ips();
        let ip_nb = params.ip_nb();

        let mut ip_entries: BTreeMap<usize, String> = BTreeMap::new();
        let mut pin_entries: BTreeMap<usize, String> = BTreeMap::new();
        for (key, value) in &props {
            let Some(field) = key.strip_prefix("Mcu.") else {
                continue;
            };
            if let Some(rest) = field.strip_prefix("IP") {
                if let Ok(index) = rest.parse::<usize>() {
                    ip_entries.insert(index, value.clone());
                }
            } else if let Some(rest) = field.strip_prefix("Pin") {
                if let Ok(index) = rest.parse::<usize>() {
                    pin_entries.insert(index, value.clone());
                }
            }
        }

        let pins_nb = props.get("Mcu.PinsNb").and_then(|v| parse_usize(v));
        let function_ips = decode_functionlist(
            props
                .get("ProjectManager.functionlistsort")
                .map(String::as_str)
                .unwrap_or(""),
        );

        Model {
            props,
            ip_entries,
            pin_entries,
            ip_nb,
            pins_nb,
            function_ips,
            ip_set,
            out_of_range,
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.props.get(key).map(String::as_str)
    }

    pub fn parse_int(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(parse_i64)
    }

    /// 外设是否生效（大小写不敏感；越界条目已不在 `ip_set` 里）。
    pub fn enabled(&self, instance: &str) -> bool {
        self.ip_set
            .iter()
            .any(|i| i.eq_ignore_ascii_case(instance))
    }

    pub fn pins(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for pin in self.pin_entries.values() {
            if !out.contains(pin) {
                out.push(pin.clone());
            }
        }
        out
    }
}

/// 执行静态校验。`no_ipdb = true` 时跳过 ipdb 桥接规则（`dead_key` 等），
/// 但触发链规则**照常执行**——这是 M5「`--no-ipdb` 仍抓悬空触发」的保证。
pub fn validate(ioc: &IocFile, db: &DbIndex, tier: Tier, no_ipdb: bool) -> Report {
    // `tier` 在 B2 的规则集相同：Standard 的取锁过闸 / 环境闸属 B5，
    // 本批只保留参数与静态校验语义，避免 19 用例因层级差异漂移。
    let _ = tier;
    let model = Model::from_ioc(ioc);
    let mut issues: Vec<Issue> = Vec::new();

    issues.extend(triggers::check_ip_index(&model));
    issues.extend(triggers::check_pin_index(&model));
    issues.extend(triggers::check_pins(&model));
    issues.extend(whitelist::pin_dead_params(&model));
    issues.extend(triggers::check_triggers(&model));
    issues.extend(triggers::check_pin_signal_instances(&model));
    issues.extend(triggers::check_adc_channels(&model));
    issues.extend(triggers::check_dma_direction(&model));

    if !no_ipdb {
        issues.extend(whitelist::dead_keys(&model));
        issues.extend(whitelist::db_bridge(&model, db));
    }
    // 单一来源自检：任何产出的规则必须已在 20 条注册表里登记（等级/码同源）。
    debug_assert!(
        issues
            .iter()
            .all(|issue| rules::all_rules().iter().any(|r| r.id == issue.rule)),
        "a finding was emitted by an unregistered rule"
    );
    Report { issues }
}

/// 全量 **20** 条规则（ARCH §10.4 D3：`rules()` 暴露 20；契约权威在 `ioc_core::contract`）。
pub fn rules() -> &'static [Rule] {
    rules::rules()
}

/// **13** 条核心跨外设规则（ARCH §10.4 D3：新增 `core_rules()`）。
pub fn core_rules() -> &'static [Rule] {
    rules::core_rules()
}

/// 固定 6 层顺序 `L0/L1/L3/L3'/L2/L4`。
pub fn layer_order() -> &'static [&'static str] {
    tiers::layer_order()
}

/// 从报告构造触发图。
pub fn triggers(report: &Report) -> TriggerGraph {
    triggers::build(report)
}

/// `ioc-check` 统一错误类型（ARCH §2.3 签名）。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CheckError {
    #[error("db error: {0}")]
    Db(String),
    #[error("invalid ioc: {0}")]
    InvalidIoc(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ioc(entries: &[(&str, &str)]) -> IocFile {
        let mut f = IocFile::new();
        for (k, v) in entries {
            f.insert((*k).to_string(), (*v).to_string());
        }
        f
    }

    #[test]
    fn rules_and_layer_order_contracts() {
        assert_eq!(rules().len(), 20);
        assert_eq!(core_rules().len(), 13);
        assert_eq!(layer_order(), &["L0", "L1", "L3", "L3'", "L2", "L4"]);
        assert_eq!(Tier::default(), Tier::Static);
    }

    #[test]
    fn legal_sample_has_zero_errors() {
        let f = ioc(&[
            ("Mcu.IPNb", "2"),
            ("Mcu.IP0", "ADC1"),
            ("Mcu.IP1", "TIM6"),
            (
                "ADC1.IPParameters",
                "NbrOfConversion,ExternalTrigConv,Channel-0#ChannelRegularConversion,Rank-0#ChannelRegularConversion",
            ),
            ("ADC1.NbrOfConversion", "1"),
            ("ADC1.ExternalTrigConv", "ADC_EXTERNALTRIG_T6_TRGO"),
            ("ADC1.Channel-0#ChannelRegularConversion", "ADC_CHANNEL_1"),
            ("ADC1.Rank-0#ChannelRegularConversion", "1"),
            ("TIM6.IPParameters", "TIM_MasterOutputTrigger"),
            ("TIM6.TIM_MasterOutputTrigger", "TIM_TRGO_UPDATE"),
            ("ProjectManager.functionlistsort", "1-Main-RCC-false-HAL-false,2-MX_TIM6_Init-TIM6-false-HAL-false"),
        ]);
        let report = validate(&f, &DbIndex::default(), Tier::Static, false);
        assert_eq!(report.error_count(), 0, "{report:?}");
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn dangling_trigger_is_an_error_and_blocks() {
        let f = ioc(&[
            ("Mcu.IPNb", "1"),
            ("Mcu.IP0", "ADC1"),
            ("ADC1.ExternalTrigConv", "ADC_EXTERNALTRIG_T1_TRGO"),
        ]);
        let report = validate(&f, &DbIndex::default(), Tier::Static, true);
        assert!(report.has_error_rule("dangling_trigger"));
        assert_eq!(report.exit_code(), 1);
        assert!(!triggers(&report).dangling.is_empty());
    }

    #[test]
    fn no_ipdb_still_catches_dangling_but_skips_dead_key() {
        let f = ioc(&[
            ("Mcu.IPNb", "1"),
            ("Mcu.IP0", "ADC1"),
            ("ADC1.IPParameters", "Rank"),
            ("ADC1.ExternalTrigConv", "ADC_EXTERNALTRIG_T1_TRGO"),
        ]);
        let with_db = validate(&f, &DbIndex::default(), Tier::Static, false);
        let no_db = validate(&f, &DbIndex::default(), Tier::Static, true);
        assert!(with_db.has_rule("dead_key"));
        assert!(!no_db.has_rule("dead_key"));
        assert!(no_db.has_error_rule("dangling_trigger"));
    }

    #[test]
    fn three_severity_tiers_are_counted_separately() {
        let report = Report {
            issues: vec![
                Issue::new("dangling_trigger", "K1", "e"),
                Issue::new("pin_not_indexed", "K2", "w"),
                Issue::new("unrecognized_trigger", "K3", "i"),
            ],
        };
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warn_count(), 1);
        assert_eq!(report.info_count(), 1);
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.codes(), vec!["E_SEM_CROSS_REF_DANGLING"]);
    }
}
