//! 触发图与跨外设规则求值（B2 / T-R2-04、T-R2-05）。
//!
//! **M5 / D6**：`ip_set` 来自 `ioc_core::ParameterIndex::in_use_ips()`，已按
//! `Mcu.IPNb` 截断越界条目；`dangling_trigger` 完全不依赖 DB，因此
//! `--no-ipdb` 仍能抓悬空触发（越界的 TIM6 会被正确判为「未启用」）。

use crate::{Issue, Model, Report};
use std::collections::BTreeSet;

/// 触发源语法类别（对齐 `TRIGGER_TOKEN_PATTERNS`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerKind {
    TimerTrgo,
    TimerTrgo2,
    TimerCc,
    Exti,
    Hrtim,
    Lptim,
    NoRef,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerRef {
    pub raw: String,
    pub kind: TriggerKind,
    pub instance: Option<String>,
    pub channel: Option<usize>,
    pub token: String,
}

const TRIGGER_VALUE_PREFIXES: &[&str] = &[
    "ADC_EXTERNALTRIG_",
    "DAC_EXTERNALTRIG_",
    "DAC_TRIGGER_",
    "ADC_",
    "DAC_",
];

const TRIGGER_FAMILIES: &[&str] = &["ADC", "DAC", "SDADC", "MDF", "ADF", "LPBAMADC", "LPBAMDAC"];

const EMPTY_TRGO: &str = "TIM_TRGO_RESET";
const EMPTY_TRGO2: &str = "TIM_TRGO2_RESET";

fn make_ref(raw: &str, token: &str, kind: TriggerKind, instance: Option<String>, channel: Option<usize>) -> TriggerRef {
    TriggerRef {
        raw: raw.to_string(),
        kind,
        instance,
        channel,
        token: token.to_string(),
    }
}

/// 解析 `ADC_EXTERNALTRIG_T6_TRGO` → `TIM6 / TimerTrgo`。
pub fn parse_trigger(value: &str) -> TriggerRef {
    let raw = value.trim();
    let mut token = raw.to_string();
    loop {
        let mut stripped: Option<String> = None;
        for prefix in TRIGGER_VALUE_PREFIXES {
            if let Some(rest) = token.strip_prefix(prefix) {
                stripped = Some(rest.to_string());
                break;
            }
        }
        match stripped {
            Some(s) if !s.is_empty() && s != token => token = s,
            _ => break,
        }
    }

    // T<n>_TRGO2 / T<n>_TRGO / T<n>_CC<m>
    if let Some(rest) = token.strip_prefix('T') {
        if let Some(n) = rest.strip_suffix("_TRGO2") {
            if let Ok(num) = n.parse::<usize>() {
                return make_ref(raw, &token, TriggerKind::TimerTrgo2, Some(format!("TIM{num}")), None);
            }
        }
        if let Some(n) = rest.strip_suffix("_TRGO") {
            if let Ok(num) = n.parse::<usize>() {
                return make_ref(raw, &token, TriggerKind::TimerTrgo, Some(format!("TIM{num}")), None);
            }
        }
        if let Some(cc) = rest.find("_CC") {
            let (n, ch) = (&rest[..cc], &rest[cc + 3..]);
            if let (Ok(num), Ok(channel)) = (n.parse::<usize>(), ch.parse::<usize>()) {
                return make_ref(raw, &token, TriggerKind::TimerCc, Some(format!("TIM{num}")), Some(channel));
            }
        }
    }

    if let Some(n) = token.strip_prefix("EXT_IT") {
        if let Ok(channel) = n.parse::<usize>() {
            return make_ref(raw, &token, TriggerKind::Exti, None, Some(channel));
        }
    }
    if let Some(trg) = token.find("_TRG") {
        if token.starts_with("HRTIM") {
            if let Ok(channel) = token[trg + 4..].parse::<usize>() {
                return make_ref(raw, &token, TriggerKind::Hrtim, Some("HRTIM1".to_string()), Some(channel));
            }
        }
    }
    if let Some(rest) = token.strip_prefix("LPTIM") {
        if let Some(n) = rest.strip_suffix("_OUT") {
            let inst = n.parse::<usize>().ok().map(|v| format!("LPTIM{v}"));
            return make_ref(raw, &token, TriggerKind::Lptim, inst, None);
        }
        if let Some(n) = rest.strip_suffix("_TRIG") {
            if let Ok(v) = n.parse::<usize>() {
                return make_ref(raw, &token, TriggerKind::Lptim, Some(format!("LPTIM{v}")), None);
            }
        }
    }
    let upper = token.to_uppercase();
    if upper.contains("SOFTWARE")
        || matches!(upper.as_str(), "SWSTART" | "SW_TRIG" | "NONE" | "DISABLE")
    {
        return make_ref(raw, &token, TriggerKind::NoRef, None, None);
    }
    make_ref(raw, &token, TriggerKind::Unknown, None, None)
}

/// 实例名前缀族（`ADC1` → `ADC`）。
pub fn family_of(instance: &str) -> String {
    instance
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_uppercase()
}

/// `<instance>.<param>` 是否是触发源类参数。
pub fn is_trigger_param(instance: &str, param: &str) -> bool {
    if !TRIGGER_FAMILIES.contains(&family_of(instance).as_str()) {
        return false;
    }
    param.starts_with("ExternalTrig") || param.starts_with("DAC_Trigger")
}

fn has_exti_signal(model: &Model) -> bool {
    model.props.iter().any(|(k, v)| k.ends_with(".Signal") && v.to_uppercase().contains("EXTI"))
}

fn out_of_range_note(model: &Model, target: &str) -> String {
    let stuck: Vec<usize> = model
        .out_of_range
        .iter()
        .filter(|(_, name)| name == target)
        .map(|(i, _)| *i)
        .collect();
    match (stuck.first(), model.ip_nb) {
        (Some(i), Some(nb)) => format!(
            "{target} 写在 Mcu.IP{i}，但 Mcu.IPNb={nb} → 索引越界，加载时该条被丢弃（D6 截断）"
        ),
        _ => format!("{target} 根本不在 Mcu.IP 列表里"),
    }
}

fn check_trgo_output(model: &Model, key: &str, target: &str, param: &str, empty: &str, rule: &'static str) -> Option<Issue> {
    let src_key = format!("{target}.{param}");
    match model.get(&src_key) {
        None => Some(Issue::new(
            rule,
            key.to_string(),
            format!("{src_key} 缺失（默认即 RESET = 不输出），触发事件永远不会到来"),
        )),
        Some(value) if value == empty => {
            let message =
                format!("{src_key}={value} 等于没有输出，配置在值域内但运行期触发事件永不发生");
            Some(Issue::new(rule, src_key, message))
        }
        Some(_) => None,
    }
}

fn check_cc_channel(model: &Model, key: &str, target: &str, channel: usize) -> Option<Issue> {
    let marker = format!("TIM_CHANNEL_{channel}");
    let ch_marker = format!("CH{channel}");
    for (k, v) in &model.props {
        if !k.starts_with(&format!("{target}.")) {
            continue;
        }
        if v == &marker || (v.contains(&marker) && k.contains("Channel")) || k.contains(&ch_marker) {
            return None;
        }
    }
    Some(Issue::new(
        "trigger_cc_channel_not_configured",
        key.to_string(),
        format!("触发源指向 {target} 的 CH{channel}，但找不到该通道被配置为输出的证据"),
    ))
}

fn check_initialized(model: &Model, key: &str, target: &str) -> Option<Issue> {
    if model.function_ips.is_empty() {
        return None;
    }
    if model.function_ips.iter().any(|v| v == target) {
        return None;
    }
    Some(Issue::new(
        "trigger_periph_not_initialized",
        key.to_string(),
        format!("{target} 已启用但不在 ProjectManager.functionlistsort，生成代码不会调用它的 Init"),
    ))
}

fn check_single(model: &Model, key: &str, r: &TriggerRef) -> Vec<Issue> {
    match r.kind {
        TriggerKind::NoRef => Vec::new(),
        TriggerKind::Unknown => vec![Issue::new(
            "unrecognized_trigger",
            key.to_string(),
            format!("触发源 `{}` 的命名不在已知语法内，无法静态判定", r.raw),
        )],
        TriggerKind::Exti => {
            if has_exti_signal(model) {
                Vec::new()
            } else {
                vec![Issue::new(
                    "dangling_exti_trigger",
                    key.to_string(),
                    format!("触发源 `{}` 依赖 EXTI 线，但没有任何引脚映射为 EXTI 信号", r.raw),
                )]
            }
        }
        TriggerKind::Hrtim => {
            if model.enabled("HRTIM1") {
                Vec::new()
            } else {
                vec![Issue::new(
                    "dangling_trigger",
                    key.to_string(),
                    format!("触发源 `{}` 指向 HRTIM1，但 HRTIM1 未启用", r.raw),
                )]
            }
        }
        TriggerKind::Lptim => {
            let candidates: Vec<String> = match &r.instance {
                Some(i) => vec![i.clone()],
                None => model
                    .ip_set
                    .iter()
                    .filter(|i| family_of(i) == "LPTIM")
                    .cloned()
                    .collect(),
            };
            if candidates.iter().any(|c| model.enabled(c)) {
                Vec::new()
            } else {
                vec![Issue::new(
                    "dangling_trigger",
                    key.to_string(),
                    format!("触发源 `{}` 指向 LPTIM 输出，但该外设未启用", r.raw),
                )]
            }
        }
        TriggerKind::TimerTrgo | TriggerKind::TimerTrgo2 | TriggerKind::TimerCc => {
            let target = r.instance.clone().unwrap_or_default();
            if !model.enabled(&target) {
                return vec![Issue::new(
                    "dangling_trigger",
                    key.to_string(),
                    format!(
                        "触发源 `{}` 指向 {target}，而 {} → 引用悬空",
                        r.raw,
                        out_of_range_note(model, &target)
                    ),
                )];
            }
            let mut out = Vec::new();
            match r.kind {
                TriggerKind::TimerTrgo => {
                    if let Some(issue) = check_trgo_output(
                        model, key, &target, "TIM_MasterOutputTrigger", EMPTY_TRGO, "silent_trigger",
                    ) {
                        out.push(issue);
                    }
                }
                TriggerKind::TimerTrgo2 => {
                    if let Some(issue) = check_trgo_output(
                        model, key, &target, "TIM_MasterOutputTrigger2", EMPTY_TRGO2, "silent_trigger2",
                    ) {
                        out.push(issue);
                    }
                }
                TriggerKind::TimerCc => {
                    if let Some(issue) = check_cc_channel(model, key, &target, r.channel.unwrap_or(0)) {
                        out.push(issue);
                    }
                }
                _ => unreachable!("timer kinds are exhausted above"),
            }
            if let Some(issue) = check_initialized(model, key, &target) {
                out.push(issue);
            }
            out
        }
    }
}

/// 遍历全部触发源参数并求值（M5：不依赖 DB）。
pub(crate) fn check_triggers(model: &Model) -> Vec<Issue> {
    let mut keys: Vec<String> = model.props.keys().cloned().collect();
    keys.sort();
    let mut out = Vec::new();
    for key in keys {
        let Some((instance, param)) = key.split_once('.') else {
            continue;
        };
        if param.contains('-') || param.contains('#') {
            continue;
        }
        if !is_trigger_param(instance, param) {
            continue;
        }
        let Some(value) = model.props.get(&key) else {
            continue;
        };
        if value.trim().is_empty() {
            continue;
        }
        let reference = parse_trigger(value);
        out.extend(check_single(model, &key, &reference));
    }
    out
}

/// `ip_index_inconsistent`（error）：索引连续性 + 计数键 + 重复实例。
pub(crate) fn check_ip_index(model: &Model) -> Vec<Issue> {
    let indices: Vec<usize> = model.ip_entries.keys().copied().collect();
    if indices.is_empty() {
        return Vec::new();
    }
    let expected: Vec<usize> = (0..indices.len()).collect();
    let mut problems: Vec<String> = Vec::new();
    if indices != expected {
        problems.push(format!("Mcu.IP 索引不连续（实际 {indices:?}，应为 0..{}）", indices.len() - 1));
    }
    match model.ip_nb {
        None => problems.push("缺少 Mcu.IPNb 计数键".to_string()),
        Some(nb) if nb != indices.len() => {
            problems.push(format!("Mcu.IPNb={nb}，但存在 {} 个 Mcu.IP<k>", indices.len()))
        }
        _ => {}
    }
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for name in model.ip_entries.values() {
        if !seen.insert(name.clone()) {
            duplicates.insert(name.clone());
        }
    }
    if !duplicates.is_empty() {
        problems.push(format!("实例重复出现：{:?}", duplicates));
    }
    if problems.is_empty() {
        Vec::new()
    } else {
        vec![Issue::new(
            "ip_index_inconsistent",
            "Mcu.IPNb",
            format!("{}；越界条目不会被加载，其中外设的配置会整体失效", problems.join("；")),
        )]
    }
}

/// `pin_index_inconsistent`（warn）。
pub(crate) fn check_pin_index(model: &Model) -> Vec<Issue> {
    let indices: Vec<usize> = model.pin_entries.keys().copied().collect();
    if indices.is_empty() {
        return Vec::new();
    }
    let expected: Vec<usize> = (0..indices.len()).collect();
    let mut problems: Vec<String> = Vec::new();
    if indices != expected {
        problems.push(format!("Mcu.Pin 索引不连续（实际 {indices:?}）"));
    }
    match model.pins_nb {
        None => problems.push("缺少 Mcu.PinsNb 计数键".to_string()),
        Some(nb) if nb != indices.len() => {
            problems.push(format!("Mcu.PinsNb={nb}，但存在 {} 个 Mcu.Pin<k>", indices.len()))
        }
        _ => {}
    }
    if problems.is_empty() {
        Vec::new()
    } else {
        vec![Issue::new("pin_index_inconsistent", "Mcu.PinsNb", problems.join("；"))]
    }
}

/// `pin_missing_signal`（warn）与 `pin_not_indexed`（warn）。
pub(crate) fn check_pins(model: &Model) -> Vec<Issue> {
    let mut out = Vec::new();
    for (index, pin) in &model.pin_entries {
        if !model.props.contains_key(&format!("{pin}.Signal")) {
            out.push(Issue::new(
                "pin_missing_signal",
                format!("Mcu.Pin{index}"),
                format!("引脚 {pin} 没有 {pin}.Signal 键"),
            ));
        }
    }
    let pins = model.pins();
    for key in model.props.keys() {
        let Some(pin) = key.strip_suffix(".Signal") else {
            continue;
        };
        if !pins.iter().any(|p| p == pin) {
            out.push(Issue::new(
                "pin_not_indexed",
                key.clone(),
                format!("引脚 {pin} 有 Signal 键，但没有出现在 Mcu.Pin<k> 索引里"),
            ));
        }
    }
    out
}

/// `<PIN>.Signal` 值里编码的外设实例前缀（只认 `字母+数字` 形态）。
pub fn signal_instance(signal: &str) -> Option<String> {
    let pos = signal.find('_')?;
    let prefix = &signal[..pos];
    if prefix.len() < 2
        || !prefix.starts_with(|c: char| c.is_ascii_alphabetic())
        || !prefix.ends_with(|c: char| c.is_ascii_digit())
        || !prefix.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(prefix.to_string())
}

/// `pin_signal_ip_dangling`（warn）：停用外设后残留的引脚条目。
pub(crate) fn check_pin_signal_instances(model: &Model) -> Vec<Issue> {
    let mut out = Vec::new();
    for (key, signal) in &model.props {
        if !key.ends_with(".Signal") {
            continue;
        }
        let Some(instance) = signal_instance(signal) else {
            continue;
        };
        if model.enabled(&instance) {
            continue;
        }
        out.push(Issue::new(
            "pin_signal_ip_dangling",
            key.clone(),
            format!("信号 `{signal}` 由 {instance} 提供，但 {instance} 不在生效的 Mcu.IP 列表里"),
        ));
    }
    out
}

fn is_adc_instance(instance: &str) -> bool {
    match instance.strip_prefix("ADC") {
        Some(rest) => !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// `adc_channel_count_mismatch`（error）：NbrOfConversion vs Channel/Rank 键。
pub(crate) fn check_adc_channels(model: &Model) -> Vec<Issue> {
    let mut out = Vec::new();
    for instance in &model.ip_set {
        if !is_adc_instance(instance) {
            continue;
        }
        let nbr_key = format!("{instance}.NbrOfConversion");
        let Some(planned) = model.parse_int(&nbr_key) else {
            continue;
        };
        let channel_prefix = format!("{instance}.Channel-");
        let rank_prefix = format!("{instance}.Rank-");
        let mut channels: BTreeSet<usize> = BTreeSet::new();
        let mut ranks: Vec<i64> = Vec::new();
        for (key, value) in &model.props {
            if let Some(rest) = key.strip_prefix(&channel_prefix) {
                if let Some(i) = rest.split('#').next().and_then(|s| s.parse::<usize>().ok()) {
                    channels.insert(i);
                }
            }
            if key.starts_with(&rank_prefix) {
                if let Ok(v) = value.trim().parse::<i64>() {
                    ranks.push(v);
                }
            }
        }
        ranks.sort();
        let mut problems: Vec<String> = Vec::new();
        if channels.len() as i64 != planned {
            problems.push(format!(
                "{nbr_key}={planned}，但存在 {} 组 Channel-<i> 键",
                channels.len()
            ));
        }
        if !ranks.is_empty() {
            let expected: Vec<i64> = (1..=ranks.len() as i64).collect();
            if ranks != expected {
                problems.push(format!("Rank 值不构成 1..{} 的排列（实际 {ranks:?}）", ranks.len()));
            }
            if ranks.len() as i64 != planned {
                problems.push(format!("Rank 条目数 {} ≠ NbrOfConversion={planned}", ranks.len()));
            }
        }
        if !problems.is_empty() {
            out.push(Issue::new("adc_channel_count_mismatch", nbr_key, problems.join("；")));
        }
    }
    out
}

/// `dma_direction_semantics`（warn）：采集类外设的 DMA 方向。
pub(crate) fn check_dma_direction(model: &Model) -> Vec<Issue> {
    let mut out = Vec::new();
    for (key, value) in &model.props {
        let parts: Vec<&str> = key.split('.').collect();
        if parts.len() != 4 || parts[0] != "Dma" || parts[3] != "Direction" {
            continue;
        }
        let family = family_of(parts[1]);
        if !["ADC", "SDADC", "DFSDM"].contains(&family.as_str()) {
            continue;
        }
        if value != "DMA_PERIPH_TO_MEMORY" {
            out.push(Issue::new(
                "dma_direction_semantics",
                key.clone(),
                format!("{family} 是数据源，但 DMA 方向是 `{value}`，采样结果不会被搬进内存"),
            ));
        }
    }
    out
}

/// 触发图的一条边。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerEdge {
    pub rule: &'static str,
    pub key: String,
    pub severity: crate::severity::Severity,
}

/// 触发图（ARCH §2.3 `TriggerGraph`）。
#[derive(Debug, Clone, Default)]
pub struct TriggerGraph {
    pub edges: Vec<TriggerEdge>,
    /// 悬空触发的键集合；`--no-ipdb` 下仍应能抓到（M5）。
    pub dangling: Vec<String>,
}

const TRIGGER_RULES: &[&str] = &[
    "dangling_trigger",
    "silent_trigger",
    "silent_trigger2",
    "trigger_cc_channel_not_configured",
    "dangling_exti_trigger",
    "trigger_periph_not_initialized",
    "unrecognized_trigger",
];

/// 从 `Report` 构造触发图。
pub fn build(report: &Report) -> TriggerGraph {
    let edges: Vec<TriggerEdge> = report
        .issues
        .iter()
        .filter(|i| TRIGGER_RULES.contains(&i.rule))
        .map(|i| TriggerEdge {
            rule: i.rule,
            key: i.key.clone(),
            severity: i.severity,
        })
        .collect();
    let dangling = edges
        .iter()
        .filter(|e| e.rule == "dangling_trigger")
        .map(|e| e.key.clone())
        .collect();
    TriggerGraph { edges, dangling }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ioc_core::IocFile;

    fn model(entries: &[(&str, &str)]) -> Model {
        let mut f = IocFile::new();
        for (k, v) in entries {
            f.insert((*k).to_string(), (*v).to_string());
        }
        Model::from_ioc(&f)
    }

    #[test]
    fn parse_trigger_families() {
        assert_eq!(parse_trigger("ADC_EXTERNALTRIG_T6_TRGO").instance, Some("TIM6".into()));
        assert_eq!(parse_trigger("ADC_EXTERNALTRIG_T6_TRGO").kind, TriggerKind::TimerTrgo);
        assert_eq!(parse_trigger("ADC_EXTERNALTRIG_T1_TRGO2").kind, TriggerKind::TimerTrgo2);
        assert_eq!(parse_trigger("ADC_EXTERNALTRIG_T2_CC3").channel, Some(3));
        assert_eq!(parse_trigger("ADC_EXTERNALTRIG_EXT_IT5").kind, TriggerKind::Exti);
        assert_eq!(parse_trigger("ADC_SOFTWARE_START").kind, TriggerKind::NoRef);
        assert_eq!(parse_trigger("SOMETHING_NEW").kind, TriggerKind::Unknown);
    }

    #[test]
    fn signal_instance_only_matches_letter_digit_prefixes() {
        assert_eq!(signal_instance("TIM6_VS_ClockSourceINT"), Some("TIM6".into()));
        assert_eq!(signal_instance("ADC1_IN1"), Some("ADC1".into()));
        assert_eq!(signal_instance("GPIO_Output"), None);
        assert_eq!(signal_instance("SYS_VS_Systick"), None);
    }

    #[test]
    fn no_ipdb_still_catches_dangling_trigger_with_d6_truncation() {
        // A8 复合缺陷：Mcu.IPNb=5，Mcu.IP5=TIM6 越界，ADC 仍指向 T6_TRGO。
        let m = model(&[
            ("Mcu.IPNb", "5"),
            ("Mcu.IP0", "ADC1"),
            ("Mcu.IP5", "TIM6"),
            ("ADC1.ExternalTrigConv", "ADC_EXTERNALTRIG_T6_TRGO"),
        ]);
        let issues = check_triggers(&m);
        assert!(issues.iter().any(|i| i.rule == "dangling_trigger"));
        let report = Report { issues };
        let graph = build(&report);
        assert!(!graph.dangling.is_empty(), "M5: --no-ipdb must still catch dangling triggers");
    }

    #[test]
    fn silent_trigger_covers_reset_and_missing_key() {
        let reset = model(&[
            ("Mcu.IPNb", "2"),
            ("Mcu.IP0", "ADC1"),
            ("Mcu.IP1", "TIM6"),
            ("ADC1.ExternalTrigConv", "ADC_EXTERNALTRIG_T6_TRGO"),
            ("TIM6.TIM_MasterOutputTrigger", "TIM_TRGO_RESET"),
        ]);
        assert!(check_triggers(&reset).iter().any(|i| i.rule == "silent_trigger"));
        let missing = model(&[
            ("Mcu.IPNb", "2"),
            ("Mcu.IP0", "ADC1"),
            ("Mcu.IP1", "TIM6"),
            ("ADC1.ExternalTrigConv", "ADC_EXTERNALTRIG_T6_TRGO"),
        ]);
        assert!(check_triggers(&missing).iter().any(|i| i.rule == "silent_trigger"));
    }
}
