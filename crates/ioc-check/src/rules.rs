//! 规则注册表（B2 / T-R2-04）：`rules()` 返回架构定义的 **13 条跨外设规则**。
//!
//! `E_ARG_TOKEN_ORDER` 是契约里的 `never_emitted` 码，**不进入本表**（T3 陷阱用例）。

use crate::severity::Severity;

/// 一条规则（ARCH §2.3 签名）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
}

/// 规则来源分层，用于解释 13 / 20 的口径差。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSource {
    /// 架构 §5.3 的 13 条跨外设核心规则。
    Core13,
    /// 后续追加的 2 条静态规则。
    Extended,
    /// `ipdb` 桥接的 5 条索引/值域规则。
    IpdbBridge,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleMeta {
    pub id: &'static str,
    pub severity: Severity,
    pub code: Option<&'static str>,
    pub doc: &'static str,
    pub source: RuleSource,
}

const E: Severity = Severity::Error;
const W: Severity = Severity::Warn;
const I: Severity = Severity::Info;

const CROSS: &str = "E_SEM_CROSS_REF_DANGLING";
const INDEX: &str = "E_CONF_INDEX_UNTRUSTED";
const DEAD: &str = "E_ARG_DEAD_KEY";
const CHANNEL: &str = "E_SEM_INCOMPLETE_CHANNEL_SET";

/// 架构门禁要求的核心 13 条。
pub const CORE_RULES: [Rule; 13] = [
    Rule { id: "dangling_trigger", severity: E },
    Rule { id: "silent_trigger", severity: E },
    Rule { id: "silent_trigger2", severity: E },
    Rule { id: "trigger_cc_channel_not_configured", severity: E },
    Rule { id: "dangling_exti_trigger", severity: E },
    Rule { id: "trigger_periph_not_initialized", severity: E },
    Rule { id: "unrecognized_trigger", severity: I },
    Rule { id: "ip_index_inconsistent", severity: E },
    Rule { id: "pin_index_inconsistent", severity: W },
    Rule { id: "pin_missing_signal", severity: W },
    Rule { id: "pin_not_indexed", severity: W },
    Rule { id: "pin_dead_param", severity: E },
    Rule { id: "adc_channel_count_mismatch", severity: E },
];

pub const ALL_RULES: [Rule; 20] = [
    CORE_RULES[0], CORE_RULES[1], CORE_RULES[2], CORE_RULES[3],
    CORE_RULES[4], CORE_RULES[5], CORE_RULES[6], CORE_RULES[7],
    CORE_RULES[8], CORE_RULES[9], CORE_RULES[10], CORE_RULES[11],
    CORE_RULES[12],
    Rule { id: "pin_signal_ip_dangling", severity: W },
    Rule { id: "dma_direction_semantics", severity: W },
    Rule { id: "dead_key", severity: E },
    Rule { id: "missing_index", severity: E },
    Rule { id: "bad_value", severity: W },
    Rule { id: "param_not_in_db", severity: I },
    Rule { id: "ip_not_in_mcu", severity: W },
];

/// 规则元数据的**唯一来源**（等级 / 码 / 中文说明 / 分层）。
pub const META: [RuleMeta; 20] = [
    RuleMeta { id: "dangling_trigger", severity: E, code: Some(CROSS), doc: "触发源值里编码的外设实例不在 Mcu.IP 列表里 → 引用悬空", source: RuleSource::Core13 },
    RuleMeta { id: "silent_trigger", severity: E, code: Some(CROSS), doc: "被引用的定时器 TRGO 为 RESET/缺失 → 触发事件永不到来", source: RuleSource::Core13 },
    RuleMeta { id: "silent_trigger2", severity: E, code: Some(CROSS), doc: "被引用的定时器 TRGO2 为 RESET/缺失", source: RuleSource::Core13 },
    RuleMeta { id: "trigger_cc_channel_not_configured", severity: E, code: Some(CROSS), doc: "触发源指向 TIMx 的 CC 通道，但该通道未配置为输出", source: RuleSource::Core13 },
    RuleMeta { id: "dangling_exti_trigger", severity: E, code: Some(CROSS), doc: "触发源指向 EXTI 线，但没有任何引脚映射为 EXTI 信号", source: RuleSource::Core13 },
    RuleMeta { id: "trigger_periph_not_initialized", severity: E, code: Some(CROSS), doc: "被引用的 IP 不在 functionlistsort 中 → 生成代码不会 Init 它", source: RuleSource::Core13 },
    RuleMeta { id: "unrecognized_trigger", severity: I, code: None, doc: "触发源命名不在已知语法内，无法静态判定", source: RuleSource::Core13 },
    RuleMeta { id: "ip_index_inconsistent", severity: E, code: Some(INDEX), doc: "Mcu.IPNb 与 Mcu.IP<k> 条目数/连续性不一致", source: RuleSource::Core13 },
    RuleMeta { id: "pin_index_inconsistent", severity: W, code: None, doc: "Mcu.PinsNb 与 Mcu.Pin<k> 条目数/连续性不一致", source: RuleSource::Core13 },
    RuleMeta { id: "pin_missing_signal", severity: W, code: None, doc: "Mcu.Pin<k> 里的引脚没有 <PIN>.Signal 键", source: RuleSource::Core13 },
    RuleMeta { id: "pin_not_indexed", severity: W, code: None, doc: "存在 <PIN>.Signal 但引脚未出现在 Mcu.Pin<k> 里", source: RuleSource::Core13 },
    RuleMeta { id: "pin_dead_param", severity: E, code: Some(DEAD), doc: "<PIN>.<param> 未列入 <PIN>.GPIOParameters 白名单", source: RuleSource::Core13 },
    RuleMeta { id: "adc_channel_count_mismatch", severity: E, code: Some(CHANNEL), doc: "NbrOfConversion 与通道索引键不一致", source: RuleSource::Core13 },
    RuleMeta { id: "pin_signal_ip_dangling", severity: W, code: None, doc: "引脚 Signal 里编码的外设实例已不在 Mcu.IP（引脚残渣）", source: RuleSource::Extended },
    RuleMeta { id: "dma_direction_semantics", severity: W, code: None, doc: "采集类外设的 DMA 方向不是 PERIPH_TO_MEMORY", source: RuleSource::Extended },
    RuleMeta { id: "dead_key", severity: E, code: Some(DEAD), doc: "键未列入 <IP>.IPParameters，加载时被忽略（ipdb）", source: RuleSource::IpdbBridge },
    RuleMeta { id: "missing_index", severity: E, code: Some(INDEX), doc: "<IP>.IPParameters 缺失（ipdb）", source: RuleSource::IpdbBridge },
    RuleMeta { id: "bad_value", severity: W, code: None, doc: "枚举值不在数据库值域内（ipdb）", source: RuleSource::IpdbBridge },
    RuleMeta { id: "param_not_in_db", severity: I, code: None, doc: "参数名不在该 IP 数据库里（ipdb）", source: RuleSource::IpdbBridge },
    RuleMeta { id: "ip_not_in_mcu", severity: W, code: None, doc: "Mcu.IP 里出现该 MCU 未定义的实例（ipdb）", source: RuleSource::IpdbBridge },
];

/// 全量 **20** 条规则（ARCH §10.4 D3 裁定：`rules()` 暴露 20 全量）。
pub fn rules() -> &'static [Rule] {
    &ALL_RULES
}

/// **13** 条核心跨外设规则（ARCH §10.4 D3 裁定：新增 `core_rules()` 暴露 13）。
pub fn core_rules() -> &'static [Rule] {
    &CORE_RULES
}

/// 内部别名：语义等同 [`rules()`]，保留 B2 调用点（`validate` 的注册自检）。
pub(crate) fn all_rules() -> &'static [Rule] {
    rules()
}

pub fn rule_meta(id: &str) -> Option<&'static RuleMeta> {
    META.iter().find(|m| m.id == id)
}

pub fn severity_of(id: &str) -> Severity {
    rule_meta(id).map(|m| m.severity).unwrap_or(Severity::Info)
}

pub fn code_of(id: &str) -> Option<&'static str> {
    rule_meta(id).and_then(|m| m.code)
}

/// 构造一条发现时统一取元数据，避免各处重复写等级/码（消除「双读」）。
pub fn classify(id: &str) -> (Severity, Option<&'static str>) {
    (severity_of(id), code_of(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_is_20_and_core_is_13() {
        assert_eq!(rules().len(), 20);
        assert_eq!(core_rules().len(), 13);
        assert_eq!(all_rules().len(), 20);
        assert_eq!(CORE_RULES.len(), 13);
        // core_rules() 的每一条都必须是 Core13 分层
        for rule in core_rules() {
            let meta = rule_meta(rule.id).expect("core rule has meta");
            assert_eq!(meta.source, RuleSource::Core13, "{}", rule.id);
        }
    }

    #[test]
    fn meta_and_rules_never_drift() {
        for rule in all_rules() {
            let meta = rule_meta(rule.id).unwrap_or_else(|| panic!("missing meta: {}", rule.id));
            assert_eq!(meta.severity, rule.severity, "{}", rule.id);
        }
        assert_eq!(META.len(), 20);
        assert_eq!(META.iter().filter(|m| m.source == RuleSource::Core13).count(), 13);
        assert_eq!(META.iter().filter(|m| m.source == RuleSource::Extended).count(), 2);
        assert_eq!(META.iter().filter(|m| m.source == RuleSource::IpdbBridge).count(), 5);
    }

    #[test]
    fn levels_and_codes_match_oracle() {
        assert_eq!(severity_of("dangling_trigger"), Severity::Error);
        assert_eq!(severity_of("pin_not_indexed"), Severity::Warn);
        assert_eq!(severity_of("unrecognized_trigger"), Severity::Info);
        assert_eq!(code_of("pin_dead_param"), Some("E_ARG_DEAD_KEY"));
        assert_eq!(code_of("dead_key"), Some("E_ARG_DEAD_KEY"));
        assert_eq!(code_of("ip_index_inconsistent"), Some("E_CONF_INDEX_UNTRUSTED"));
        assert_eq!(code_of("adc_channel_count_mismatch"), Some("E_SEM_INCOMPLETE_CHANNEL_SET"));
        assert_eq!(code_of("pin_index_inconsistent"), None);
    }

    #[test]
    fn never_emitted_token_order_code_is_not_registered() {
        assert!(META.iter().all(|m| m.code != Some("E_ARG_TOKEN_ORDER")));
        assert!(rule_meta("E_ARG_TOKEN_ORDER").is_none());
    }
}
