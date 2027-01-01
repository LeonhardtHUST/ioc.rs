//! 兼容策略（G5a 不回退）：`peripherals[]` 的旧 `notable` / `key_count` 字段仍保留
//! （形状不变）；`clocks` 不再有旧数组，G5a 侧读 `clocks` 的测试已迁移到映射字段。

use ioc_core::{IocFile, Issue, ProjectionDetailCode, Severity};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// `clocks.inputs` 的已知可写 `RCC` 参数白名单（`RCC.` 之后的名字，11 个）。
///
pub const CLOCK_INPUT_KEYS: [&str; 11] = [
    "EXTERNAL_CLOCK_VALUE",
    "FamilyName",
    "HSE_VALUE",
    "HSI48_VALUE",
    "HSI_VALUE",
    "LSE_VALUE",
    "LSI_VALUE",
    "PLLM",
    "PLLN",
    "PLLSourceVirtual",
    "SYSCLKSource",
];

pub const NON_WRITABLE_REASONS: [&str; 3] = ["derived", "bookkeeping", "unverified"];

pub const REASONS_MUST_HAVE_EVIDENCE: [NonWritableReason; 2] =
    [NonWritableReason::Derived, NonWritableReason::Bookkeeping];

/// Flag/Nb 族里**被表 A 点名且有实测依据**的成员（今天恰好 1 个）。
///
pub const VERIFIED_FLAG_KEYS: [&str; 1] = ["NbrOfConversionFlag"];

pub const BOOKKEEPING_PARAMS: [&str; 0] = [];

/// §3.2.1 表 A（硬拒）的精确名。只用于“有没有依据”的判定（V8c/V8e），
/// **不是** `plan_changes` 的输入端拒绝实现（那是 B5）。
pub const HARD_REJECT_EXACT: [&str; 6] = [
    "IPParameters",
    "NbrOfConversionFlag",
    "Locked",
    "IPNb",
    "GPIOParameters",
    "PinsNb",
];

/// §3.2.1 表 A 的后缀族（大小写不敏感，只匹配名字末尾连续段）。
pub const HARD_REJECT_SUFFIXES: [&str; 2] = ["Freq_Value", "Freq"];

/// §3.2.1 表 A ∪ 表 B 的精确名（V8 的“不得进 writable”判据）。
pub const REJECTED_EXACT: [&str; 10] = [
    "RequestsNb",
    "Locked",
    "master",
    "GPIOParameters",
    "PinsNb",
    "NbrOfConversionFlag",
    "IPNb",
    "ThirdPartyNb",
    "IPParameters",
    "slave",
];

/// §3.2.1 表 A ∪ 表 B 的后缀族（V8 的“不得进 writable”判据）。
pub const REJECTED_SUFFIXES: [&str; 4] = ["Freq_Value", "Freq", "Flag", "Nb"];

/// `notable` 的条数上限；超出必须披露省略量（`notable_omitted`）。
pub const NOTABLE_LIMIT: usize = 12;

/// `<IP>.IPParameters` 白名单判定里要跳过的结构键（与 `ioc-check` 的 `IPPARAM_EXEMPT` 同源）。
pub const IPPARAM_EXEMPT: [&str; 7] = [
    "IPParameters",
    "IPParametersWithoutCheck",
    "userName",
    "LockedElements",
    "SecureElements",
    "SecureLockedElements",
    "GPIOParameters",
];

/// 索引键 / 记账键：不是参数，**不得出现在 `clocks.*` 任何一栏**。
///
/// 真值：`iocdiff.INDEX_KEY_SUFFIXES`（`IPParameters` / `GPIOParameters` /
/// `IPParametersWithoutCheck`）+ 既有兼容规则跳过的四个名字。
pub const NON_PARAM_NAMES: [&str; 7] = [
    "IPParameters",
    "GPIOParameters",
    "IPParametersWithoutCheck",
    "userName",
    "LockedElements",
    "SecureElements",
    "SecureLockedElements",
];

/// `non_writable` 的 `reason` 闭集（类型层闭集；自由字符串不可构造）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonWritableReason {
    Derived,
    Bookkeeping,
    Unverified,
}

impl NonWritableReason {
    pub const ALL: [NonWritableReason; 3] = [
        NonWritableReason::Derived,
        NonWritableReason::Bookkeeping,
        NonWritableReason::Unverified,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            NonWritableReason::Derived => "derived",
            NonWritableReason::Bookkeeping => "bookkeeping",
            NonWritableReason::Unverified => "unverified",
        }
    }

    pub fn from_str(raw: &str) -> Option<NonWritableReason> {
        NonWritableReason::ALL
            .into_iter()
            .find(|reason| reason.as_str() == raw)
    }
}

/// 派生形态：`freq` / `freq_value` / `freqvalue` 收尾，大小写不敏感。
///
pub fn is_derived_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("freq") || lower.ends_with("freq_value") || lower.ends_with("freqvalue")
}

pub fn is_unnamed_flag_family(name: &str) -> bool {
    name.ends_with("Flag") || name.ends_with("Nb")
}

/// Flag/Nb 族里被表 A 点名的成员。
pub fn is_verified_flag_key(name: &str) -> bool {
    VERIFIED_FLAG_KEYS.contains(&name)
}

/// 为兼容已有参考行为而移植的非可写原因分类。可写时返回 `None`。
///
pub fn non_writable_reason(token: &str) -> Option<NonWritableReason> {
    if is_derived_name(token) {
        return Some(NonWritableReason::Derived);
    }
    if is_unnamed_flag_family(token) {
        return Some(if is_verified_flag_key(token) {
            NonWritableReason::Derived
        } else {
            NonWritableReason::Unverified
        });
    }
    if BOOKKEEPING_PARAMS.contains(&token) {
        return Some(NonWritableReason::Bookkeeping);
    }
    if token == "master" {
        return Some(NonWritableReason::Unverified);
    }
    None
}

/// 空占位值（`""` / `null` / `null|null|null`）。
pub fn is_placeholder(value: &str) -> bool {
    if value.trim().is_empty() {
        return true;
    }
    value.split('|').all(|part| {
        let part = part.trim().to_ascii_lowercase();
        part.is_empty() || part == "null"
    })
}

/// `RCC.*` 值折成数值（仅供 `clocks.derived`；折不出保持原字符串）。
fn numeric_value(text: &str) -> Value {
    let candidate = text.trim();
    if let Ok(value) = candidate.parse::<i64>() {
        return json!(value);
    }
    if let Ok(value) = candidate.parse::<u64>() {
        return json!(value);
    }
    if let Ok(value) = candidate.parse::<f64>() {
        if value.is_finite() {
            return json!(value);
        }
    }
    json!(text)
}

/// 一个实例的 `keys` 三栏（`dead` 是 `<IP>.<token>` 全名）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeysProjection {
    pub writable: BTreeMap<String, String>,
    pub non_writable: BTreeMap<String, NonWritableReason>,
    pub dead: Vec<String>,
}

impl KeysProjection {
    /// `writable + non_writable`（`dead` 不参与 `live_keys` 等式）。
    pub fn cover_count(&self) -> usize {
        self.writable.len() + self.non_writable.len()
    }

    pub fn covers(&self, live_keys: usize) -> bool {
        self.cover_count() == live_keys
    }

    pub fn to_json(&self) -> Value {
        let non_writable: Map<String, Value> = self
            .non_writable
            .iter()
            .map(|(name, reason)| (name.clone(), json!(reason.as_str())))
            .collect();
        json!({
            "writable": self.writable,
            "non_writable": Value::Object(non_writable),
            "dead": self.dead,
        })
    }
}

/// 一个在用实例的投影数据。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeripheralProjection {
    pub instance: String,
    pub declared_tokens: usize,
    pub live_keys: usize,
    pub dead_keys: usize,
    pub keys: KeysProjection,
    /// 未截断的 notable（按名排序）。
    pub notable: BTreeMap<String, String>,
    pub notable_omitted: usize,
}

impl PeripheralProjection {
    pub fn notable_shown(&self) -> BTreeMap<String, String> {
        self.notable
            .iter()
            .take(NOTABLE_LIMIT)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// G5b 新增字段（旧字段由调用方保留，互不覆盖）。
    pub fn to_json(&self) -> Value {
        json!({
            "live_keys": self.live_keys,
            "dead_keys": self.dead_keys,
            "keys": self.keys.to_json(),
            "notable_map": self.notable_shown(),
        })
    }
}

fn tokens_of(file: &IocFile, instance: &str) -> Vec<String> {
    file.get(&format!("{instance}.IPParameters"))
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// 结构判据的死键：`<IP>.<suffix>` 有值行但 `suffix` 不在 `IPParameters` 白名单。
///
pub fn dead_keys_of(file: &IocFile, instance: &str) -> Vec<String> {
    let tokens = tokens_of(file, instance);
    let mut dead = Vec::new();
    let prefix = format!("{instance}.");
    for key in file.entries.keys() {
        let Some(suffix) = key.strip_prefix(&prefix) else {
            continue;
        };
        if IPPARAM_EXEMPT.contains(&suffix) || tokens.iter().any(|t| t == suffix) {
            continue;
        }
        dead.push(key.clone());
    }
    dead.sort();
    dead
}

/// 把白名单内有值的 token 拆成 `(writable, non_writable{name: reason})`。
pub fn split_live_keys(
    file: &IocFile,
    instance: &str,
    live_tokens: &[String],
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, NonWritableReason>,
) {
    let mut writable = BTreeMap::new();
    let mut non_writable = BTreeMap::new();
    for token in live_tokens {
        let value = file
            .get(&format!("{instance}.{token}"))
            .unwrap_or_default()
            .to_string();
        match non_writable_reason(token) {
            None => {
                writable.insert(token.clone(), value);
            }
            Some(reason) => {
                non_writable.insert(token.clone(), reason);
            }
        }
    }
    (writable, non_writable)
}

pub fn notable_of(
    file: &IocFile,
    instance: &str,
    live_tokens: &[String],
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for token in live_tokens {
        if token.contains('#') || token == "master" {
            continue;
        }
        if is_unnamed_flag_family(token) || is_derived_name(token) {
            continue;
        }
        let value = file.get(&format!("{instance}.{token}")).unwrap_or("");
        if is_placeholder(value) {
            continue;
        }
        out.insert(token.clone(), value.to_string());
    }
    out
}

/// 一个实例的完整投影（纯函数：只读已解析的 `.ioc`）。
pub fn project_peripheral(file: &IocFile, instance: &str) -> PeripheralProjection {
    let declared = tokens_of(file, instance);
    let live_tokens: Vec<String> = declared
        .iter()
        .filter(|token| file.get(&format!("{instance}.{token}")).is_some())
        .cloned()
        .collect();
    let (writable, non_writable) = split_live_keys(file, instance, &live_tokens);
    let dead = dead_keys_of(file, instance);
    let notable = notable_of(file, instance, &live_tokens);
    let notable_omitted = notable.len().saturating_sub(NOTABLE_LIMIT);
    PeripheralProjection {
        instance: instance.to_string(),
        declared_tokens: declared.len(),
        live_keys: live_tokens.len(),
        dead_keys: dead.len(),
        keys: KeysProjection {
            writable,
            non_writable,
            dead,
        },
        notable,
        notable_omitted,
    }
}

/// `clocks` 三栏（`inputs` 仅白名单；`derived` 仅派生形态；其余 `unclassified`）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClocksProjection {
    /// 完整键名（`RCC.<名>`）→ 原值（枚举/字符串）。
    pub inputs: BTreeMap<String, String>,
    /// 完整键名 → 数值（折不出原字符串）。
    pub derived: BTreeMap<String, Value>,
    /// 完整键名 → 原值（判不了归属，**不得视为可写**）。
    pub unclassified: BTreeMap<String, String>,
}

impl ClocksProjection {
    pub fn to_json(&self) -> Value {
        json!({
            "inputs": self.inputs,
            "derived": self.derived,
            "unclassified": self.unclassified,
            "derived_count": self.derived.len(),
            "unclassified_count": self.unclassified.len(),
        })
    }
}

pub fn project_clocks(file: &IocFile) -> ClocksProjection {
    let mut projection = ClocksProjection::default();
    for (key, value) in &file.entries {
        let Some(name) = key.strip_prefix("RCC.") else {
            continue;
        };
        if NON_PARAM_NAMES.contains(&name) {
            continue;
        }
        if is_derived_name(name) {
            projection.derived.insert(key.clone(), numeric_value(value));
        } else if CLOCK_INPUT_KEYS.contains(&name) {
            projection.inputs.insert(key.clone(), value.clone());
        } else {
            projection.unclassified.insert(key.clone(), value.clone());
        }
    }
    projection
}

/// `clocks.unclassified` 非空 ⇒ 每键一条 `warn` / `code=null` /
/// `detail_code=clock_key_unclassified` / `target=RCC.<键名>`。
pub fn clock_key_unclassified_issues(clocks: &ClocksProjection) -> Vec<Issue> {
    clocks
        .unclassified
        .keys()
        .map(|key| {
            Issue::projection_warn(
                ProjectionDetailCode::ClockKeyUnclassified,
                key.clone(),
                format!("{key} 既不在已知可写时钟键白名单，也不匹配派生形态（*Freq*）"),
            )
        })
        .collect()
}

/// `modes_xml_missing` 的纯判定：用于 `used_ips` ∩ `by_instance` 且 Modes 不可用的实例。
///
/// `by_instance` 的 value 是 `(IP 名, 版本)`；`modes_available(name, version)` 由调用方
/// 用已装载 DB 提供（本模块不碰 IO/DB）。`used_ips` 不排序时输出也稳定（内部排序去重）。
pub fn modes_xml_missing_targets<F>(
    used_ips: &[String],
    by_instance: &BTreeMap<String, (String, String)>,
    mut modes_available: F,
) -> Vec<String>
where
    F: FnMut(&str, &str) -> bool,
{
    let mut used: Vec<&String> = used_ips.iter().collect();
    used.sort();
    used.dedup();
    let mut out = Vec::new();
    for instance in used {
        let Some((name, version)) = by_instance.get(instance) else {
            continue;
        };
        if !modes_available(name, version) {
            out.push(instance.clone());
        }
    }
    out
}

pub fn modes_xml_missing_issues<F>(
    used_ips: &[String],
    by_instance: &BTreeMap<String, (String, String)>,
    modes_available: F,
) -> Vec<Issue>
where
    F: FnMut(&str, &str) -> bool,
{
    modes_xml_missing_targets(used_ips, by_instance, modes_available)
        .into_iter()
        .map(|instance| {
            let (name, version) = by_instance.get(&instance).cloned().unwrap_or_default();
            Issue::projection_warn(
                ProjectionDetailCode::ModesXmlMissing,
                instance.clone(),
                format!(
                    "{instance}: 找不到 {name}-{version}_Modes.xml，该 IP 降级为不可校验\
                     （本次未做参数值域判定）"
                ),
            )
        })
        .collect()
}

/// 空 DB 的显式降级（**不是**“通过”）：G5b 的 Modes 值域检测 NOT RUN。
///
/// `Services::offline` 语义不变（空索引），但空索引不得让 DB 相关判定静默失能。
pub fn db_not_loaded_issue() -> Issue {
    Issue::new(
        None,
        Severity::Warn,
        None::<String>,
        "DB 未装载：G5b 的 modes_xml_missing 值域降级检测 NOT RUN（空 DB 不等于通过）",
    )
}

pub fn rejected_key_matches(name: &str, exact: &[&str], suffixes: &[&str]) -> Vec<String> {
    if exact.iter().any(|candidate| *candidate == name) {
        return vec![name.to_string()];
    }
    let lower = name.to_ascii_lowercase();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for suffix in suffixes {
        let suffix_lower = suffix.to_ascii_lowercase();
        if lower.ends_with(&suffix_lower) && seen.insert(suffix_lower.clone()) {
            out.push((*suffix).to_string());
        }
    }
    out
}

pub fn rejected_key_hit(name: &str, exact: &[&str], suffixes: &[&str]) -> bool {
    !rejected_key_matches(name, exact, suffixes).is_empty()
}

fn value_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn bare_name(name: &str) -> &str {
    name.split_once('.').map(|(_, bare)| bare).unwrap_or(name)
}

/// JSON 数组里的键名：字符串取原文（不能 `Value::to_string()`，那会带引号）。
fn value_key(item: &Value) -> String {
    item.as_str()
        .map(str::to_string)
        .unwrap_or_else(|| item.to_string())
}

/// **V8 的谓词**：`peripherals[].keys` 的结构判据（纯函数，可用老输出自检）。
///
/// 判据全部来自契约闭集：三栏存在且两两不相交、§3.2.1 禁写键不得在 `writable`、
/// `reason` 在闭集内、`writable + non_writable == live_keys`（`dead` 不参与）。
pub fn keys_structure_violations(keys: &Value, live_keys: Option<u64>) -> Vec<String> {
    let Some(obj) = keys.as_object() else {
        return vec![format!("keys 不是对象（{}）", value_type_name(keys))];
    };
    let mut problems = Vec::new();
    if obj.contains_key("live") {
        problems.push(
            "出现已废弃的字段名 `live`（应为 writable/non_writable/dead 三栏）—— \
             旧名复现说明有代码路径没切"
                .to_string(),
        );
    }
    for required in ["writable", "non_writable", "dead"] {
        if !obj.contains_key(required) {
            problems.push(format!("缺 `{required}` 栏"));
        }
    }

    let writable = obj.get("writable").and_then(Value::as_object);
    let non_writable = obj.get("non_writable").and_then(Value::as_object);
    let dead = obj.get("dead").and_then(Value::as_array);

    if let Some(writable) = writable {
        let leaked: Vec<&String> = writable
            .keys()
            .filter(|name| rejected_key_hit(name, &REJECTED_EXACT, &REJECTED_SUFFIXES))
            .collect();
        if !leaked.is_empty() {
            problems.push(format!(
                "§3.2.1 禁写键出现在 writable 里: {:?}（写回会被静默重算/拒绝）",
                &leaked[..leaked.len().min(4)]
            ));
        }
    }

    if let Some(non_writable) = non_writable {
        let mut bad: Vec<(&String, &str)> = Vec::new();
        let mut histogram: BTreeMap<String, usize> = BTreeMap::new();
        for (name, reason) in non_writable {
            let raw = reason.as_str().unwrap_or("");
            *histogram.entry(raw.to_string()).or_default() += 1;
            if NonWritableReason::from_str(raw).is_none() {
                bad.push((name, raw));
            }
        }
        if !bad.is_empty() {
            problems.push(format!(
                "{}/{} 个键的 reason 不在闭集 {:?} 里：{:?}（自由文本会退化成没人读的注释）",
                bad.len(),
                non_writable.len(),
                NON_WRITABLE_REASONS,
                &bad[..bad.len().min(3)]
            ));
        }
        let _ = histogram;
    }

    if let (Some(live_keys), Some(writable), Some(non_writable)) =
        (live_keys, writable, non_writable)
    {
        let total = writable.len() + non_writable.len();
        if total != live_keys as usize {
            problems.push(format!(
                "writable({}) + non_writable({}) = {total} ≠ live_keys({live_keys}) —— \
                 白名单内有值的键必须恰好分进这两栏",
                writable.len(),
                non_writable.len()
            ));
        }
    }

    let mut sets: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    if let Some(writable) = writable {
        sets.insert("writable", writable.keys().cloned().collect());
    }
    if let Some(non_writable) = non_writable {
        sets.insert("non_writable", non_writable.keys().cloned().collect());
    }
    if let Some(dead) = dead {
        sets.insert(
            "dead",
            dead.iter()
                .map(|item| bare_name(&value_key(item)).to_string())
                .collect(),
        );
    }
    let labels: Vec<&str> = sets.keys().copied().collect();
    for (index, left) in labels.iter().enumerate() {
        for right in labels.iter().skip(index + 1) {
            let both: Vec<&String> = sets[*left].intersection(&sets[*right]).collect();
            if !both.is_empty() {
                problems.push(format!(
                    "同一个键同时在 {left} 与 {right} 里: {:?}",
                    &both[..both.len().min(4)]
                ));
            }
        }
    }
    problems
}

/// **V8c 的谓词**：`derived` / `bookkeeping` 的 `reason` 必须能在表 A 指到依据。
pub fn unbacked_reason_violations(
    keys: &Value,
    exact: &[&str],
    suffixes: &[&str],
    must_have: &[NonWritableReason],
) -> Vec<String> {
    let Some(non_writable) = keys.get("non_writable").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, reason) in non_writable {
        let raw = reason.as_str().unwrap_or("");
        let needs_evidence = must_have.iter().any(|reason| reason.as_str() == raw);
        if needs_evidence && !rejected_key_hit(name, exact, suffixes) {
            out.push(format!(
                "{name} 的 reason={raw:?}，但 §3.2.1 里找不到它的依据"
            ));
        }
    }
    out.sort();
    out
}

/// **V8e 的谓词**：命中表 A ⇔ `reason ∈ {derived, bookkeeping}`（双向）。
pub fn pointed_naming_violations(
    non_writable: &BTreeMap<String, NonWritableReason>,
    exact: &[&str],
    suffixes: &[&str],
    must_have: &[NonWritableReason],
) -> Vec<String> {
    let mut out = Vec::new();
    for (name, reason) in non_writable {
        let evidence = rejected_key_matches(name, exact, suffixes);
        let needs_evidence = must_have.contains(reason);
        if !evidence.is_empty() && !needs_evidence {
            out.push(format!(
                "{name} 命中表 A（依据 {evidence:?}）但 reason={:?} —— \
                 有实测依据的键必须落在有依据的档，标 unverified 是两份证据表示失同步",
                reason.as_str()
            ));
        }
        if evidence.is_empty() && needs_evidence {
            out.push(format!(
                "{name} 的 reason={:?}，但表 A 里没有它的依据 —— 无证据地断言“它是算出来的”",
                reason.as_str()
            ));
        }
    }
    out
}

/// **V8g 的谓词**：注入的未点名族成员必须落在 `non_writable` 且 reason=`unverified`。
pub fn unnamed_flag_reason_violations(peripheral: &Value, probes: &[&str]) -> Vec<String> {
    let keys = peripheral.get("keys").cloned().unwrap_or(Value::Null);
    let writable = keys.get("writable").and_then(Value::as_object);
    let non_writable = keys.get("non_writable").and_then(Value::as_object);
    let mut out = Vec::new();
    for probe in probes {
        if writable.is_some_and(|writable| writable.contains_key(*probe)) {
            out.push(format!("{probe} 出现在 writable —— 未验证族成员不是写入口"));
            continue;
        }
        let reason = non_writable
            .and_then(|non_writable| non_writable.get(*probe))
            .and_then(Value::as_str);
        if reason != Some("unverified") {
            out.push(format!(
                "{probe} 的 reason={reason:?}，应为 unverified —— 未被表 A 点名的族成员\
                 不冒领 derived（点名制度：部分实测 ⇒ 点名，点名之外即未验证）"
            ));
        }
    }
    out
}

fn names_of(value: Option<&Value>) -> BTreeSet<String> {
    match value {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .or_else(|| item.get("key").and_then(Value::as_str).map(str::to_string))
            })
            .collect(),
        _ => BTreeSet::new(),
    }
}

fn strip_rcc(names: BTreeSet<String>) -> BTreeSet<String> {
    names
        .into_iter()
        .map(|name| {
            name.strip_prefix("RCC.")
                .unwrap_or(name.as_str())
                .to_string()
        })
        .collect()
}

/// **V9 的谓词**：`clocks` 三栏 ↔ `peripherals[RCC].keys` 三栏描述同一组事实。
///
pub fn clocks_vs_peripheral_violations(clocks: &Value, rcc_keys: &Value) -> Vec<String> {
    let clocks_inputs = names_of(clocks.get("inputs"));
    let clocks_derived = names_of(clocks.get("derived"));

    let right_derived = match rcc_keys.get("non_writable").and_then(Value::as_object) {
        Some(non_writable) => non_writable
            .iter()
            .filter(|(_, reason)| reason.as_str() == Some("derived"))
            .map(|(name, _)| name.clone())
            .collect(),
        None => names_of(rcc_keys.get("derived")),
    };

    let mut problems = Vec::new();
    for (label, left, right) in [
        (
            "clocks.inputs ↔ RCC.keys.writable",
            clocks_inputs,
            names_of(rcc_keys.get("writable")),
        ),
        (
            "clocks.derived ↔ RCC.keys.non_writable(derived)",
            clocks_derived,
            right_derived,
        ),
    ] {
        let a = strip_rcc(left);
        let b = strip_rcc(right);
        if a != b {
            let only_left: Vec<&String> = a.difference(&b).take(4).collect();
            let only_right: Vec<&String> = b.difference(&a).take(4).collect();
            problems.push(format!(
                "{label} 不一致：只在 clocks 侧 {only_left:?}；只在 peripherals 侧 {only_right:?}\
                 （同一事实两处不一致 ⇒ Agent 读哪一处就得到不同答案）"
            ));
        }
    }
    problems
}

fn bucket_sets(peripheral: &Value) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let keys = peripheral.get("keys").cloned().unwrap_or(Value::Null);
    let dead = keys
        .get("dead")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| bare_name(&value_key(item)).to_string())
                .collect()
        })
        .unwrap_or_default();
    (
        names_of(keys.get("writable")),
        names_of(keys.get("non_writable")),
        dead,
    )
}

fn json_int(value: Option<&Value>) -> Option<u64> {
    value.and_then(Value::as_u64)
}

/// **V10 的谓词**：删掉一个“有值的白名单 token”的值行后，三件事必须同时成立。
pub fn live_keys_drop_violations(base: &Value, mutated: &Value, token: &str) -> Vec<String> {
    let base_live = json_int(base.get("live_keys"));
    let mutated_live = json_int(mutated.get("live_keys"));
    let (Some(base_live), Some(mutated_live)) = (base_live, mutated_live) else {
        return vec![format!(
            "live_keys 不是整数（base={:?}, mutated={:?}）",
            base.get("live_keys"),
            mutated.get("live_keys")
        )];
    };
    let mut problems = Vec::new();
    if mutated_live + 1 != base_live {
        problems.push(format!(
            "删掉 `{token}` 的值行后 live_keys 从 {base_live} 变成 {mutated_live}，\
             应恰好减 1（差 {}）—— `live_keys` 必须是「白名单内且有值」的键数",
            base_live as i64 - mutated_live as i64
        ));
    }
    let (mut_w, mut_nw, mut_dead) = bucket_sets(mutated);
    for (label, bucket) in [
        ("writable", &mut_w),
        ("non_writable", &mut_nw),
        ("dead", &mut_dead),
    ] {
        if bucket.contains(token) {
            problems.push(format!(
                "`{token}` 没有值，却出现在 {label} 里（没有值 ≠ 可写 ≠ 被丢弃）"
            ));
        }
    }
    let (base_w, base_nw, base_dead) = bucket_sets(base);
    let base_all: BTreeSet<String> = base_w
        .union(&base_nw)
        .cloned()
        .chain(base_dead.iter().cloned())
        .collect();
    let mut remaining: BTreeSet<String> = base_all;
    remaining.remove(token);
    let mutated_all: BTreeSet<String> = mut_w
        .union(&mut_nw)
        .cloned()
        .chain(mut_dead.iter().cloned())
        .collect();
    let left_over: Vec<&String> = mutated_all.difference(&remaining).collect();
    if !left_over.is_empty() {
        problems.push(format!(
            "除 `{token}` 外还有键的位置变了：{left_over:?}（删一个不该串一个）"
        ));
    }
    problems
}

/// **V7 的判据**：`clocks.inputs` 白名单与契约表**双向包含**，文档自称个数要对得上。
///
pub fn clock_whitelist_drift(doc_keys: &BTreeSet<String>, claimed: Option<usize>) -> Vec<String> {
    let impl_keys: BTreeSet<String> = CLOCK_INPUT_KEYS.iter().map(|k| k.to_string()).collect();
    let mut problems = Vec::new();
    let impl_only: Vec<&String> = impl_keys.difference(doc_keys).collect();
    let doc_only: Vec<&String> = doc_keys.difference(&impl_keys).collect();
    if !impl_only.is_empty() {
        problems.push(format!(
            "实现有、文档无 (A-B): {impl_only:?} → 该键是新的可写参数，补契约表并说明为什么它可写"
        ));
    }
    if !doc_only.is_empty() {
        problems.push(format!(
            "文档有、实现无 (B-A): {doc_only:?} → 要么实现漏了，要么它是已废弃键/结构键，删文档条目"
        ));
    }
    if let Some(claimed) = claimed {
        if claimed != doc_keys.len() {
            problems.push(format!(
                "文档自称 {claimed} 个，实际列出 {} 个",
                doc_keys.len()
            ));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ioc(entries: &[(&str, &str)]) -> IocFile {
        let mut file = IocFile::new();
        for (key, value) in entries {
            file.insert((*key).to_string(), (*value).to_string());
        }
        file
    }

    fn strings(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn reason_classification_matches_oracle() {
        assert_eq!(
            non_writable_reason("AHBFreq_Value"),
            Some(NonWritableReason::Derived)
        );
        assert_eq!(
            non_writable_reason("SYSCLKFreq_VALUE"),
            Some(NonWritableReason::Derived),
            "CubeMX 把最后一段写成全大写，IGNORECASE 必须覆盖"
        );
        assert_eq!(
            non_writable_reason("NbrOfConversionFlag"),
            Some(NonWritableReason::Derived)
        );
        assert_eq!(
            non_writable_reason("QaProbeFlag"),
            Some(NonWritableReason::Unverified)
        );
        assert_eq!(
            non_writable_reason("QaProbeNb"),
            Some(NonWritableReason::Unverified)
        );
        assert_eq!(
            non_writable_reason("master"),
            Some(NonWritableReason::Unverified)
        );
        assert_eq!(non_writable_reason("slave"), None);
        // 输入侧反例：名字像派生，实为输入 / 普通参数
        assert_eq!(non_writable_reason("HSE_VALUE"), None);
        assert_eq!(non_writable_reason("Overrun"), None);
        // 闭集三值都可往返
        for reason in NonWritableReason::ALL {
            assert_eq!(NonWritableReason::from_str(reason.as_str()), Some(reason));
        }
        assert_eq!(NonWritableReason::from_str("because"), None);
    }

    #[test]
    fn flag_family_named_vs_unnamed_is_not_by_family() {
        assert!(is_unnamed_flag_family("QaProbeFlag"));
        assert!(is_unnamed_flag_family("QaProbeNb"));
        assert!(!is_unnamed_flag_family("QaProbe"));
        assert!(is_verified_flag_key("NbrOfConversionFlag"));
        assert!(!is_verified_flag_key("QaProbeFlag"));
        // 变异：点名成员给 derived，未点名成员给 unverified —— 两档必须不同
        assert_ne!(
            non_writable_reason("NbrOfConversionFlag"),
            non_writable_reason("QaProbeFlag")
        );
    }

    #[test]
    fn live_keys_needs_value_and_buckets_cover() {
        let file = ioc(&[
            ("ADC1.IPParameters", "Rank,Channel,Dangling"),
            ("ADC1.Rank", "1"),
            ("ADC1.Channel", "ADC_CHANNEL_1"),
        ]);
        let projected = project_peripheral(&file, "ADC1");
        assert_eq!(projected.declared_tokens, 3);
        assert_eq!(projected.live_keys, 2, "Dangling 只有声明没有值，不算 live");
        assert_eq!(projected.keys.writable.len(), 2);
        assert!(projected.keys.non_writable.is_empty());
        assert!(projected.keys.covers(projected.live_keys));
        assert_eq!(projected.dead_keys, 0);
    }

    #[test]
    fn dead_keys_are_structural_and_counted_separately() {
        let file = ioc(&[
            ("ADC1.IPParameters", "Rank,Channel"),
            ("ADC1.Rank", "1"),
            ("ADC1.Channel", "ADC_CHANNEL_1"),
            ("ADC1.CommonPathInternal", "ADC_COMMON_PATH_INTERNAL"),
            ("ADC1.userName", "x"),
        ]);
        let projected = project_peripheral(&file, "ADC1");
        assert_eq!(
            projected.keys.dead,
            vec!["ADC1.CommonPathInternal".to_string()]
        );
        assert_eq!(projected.dead_keys, 1);
        assert_eq!(projected.live_keys, 2, "dead 不参与 live_keys");
        assert_eq!(projected.keys.cover_count(), 2);
        assert!(
            !projected.keys.dead.iter().any(|k| k.ends_with("userName")),
            "结构键不是 dead key"
        );
    }

    #[test]
    fn keys_three_buckets_split_with_reasons() {
        let file = ioc(&[
            (
                "ADC1.IPParameters",
                "Rank,AHBFreq_Value,NbrOfConversionFlag,master,QaProbeFlag",
            ),
            ("ADC1.Rank", "1"),
            ("ADC1.AHBFreq_Value", "170000000"),
            ("ADC1.NbrOfConversionFlag", "1"),
            ("ADC1.master", "1"),
            ("ADC1.QaProbeFlag", "1"),
        ]);
        let projected = project_peripheral(&file, "ADC1");
        assert_eq!(projected.live_keys, 5);
        assert_eq!(projected.keys.writable, strings(&[("Rank", "1")]));
        assert_eq!(
            projected.keys.non_writable,
            BTreeMap::from([
                ("AHBFreq_Value".to_string(), NonWritableReason::Derived),
                (
                    "NbrOfConversionFlag".to_string(),
                    NonWritableReason::Derived
                ),
                ("QaProbeFlag".to_string(), NonWritableReason::Unverified),
                ("master".to_string(), NonWritableReason::Unverified),
            ])
        );
        assert_eq!(projected.keys.cover_count(), projected.live_keys);
        let json = projected.keys.to_json();
        assert_eq!(json["writable"]["Rank"], json!("1"));
        assert_eq!(json["non_writable"]["master"], json!("unverified"));
        assert!(json["dead"].as_array().unwrap().is_empty());
    }

    #[test]
    fn notable_excludes_channels_flags_placeholders_master_and_freq() {
        let mut entries: Vec<(String, String)> = vec![
            ("TIM6.IPParameters".to_string(), String::new()),
            ("TIM6.Prescaler".to_string(), "1".to_string()),
            ("TIM6.Period".to_string(), "84".to_string()),
            ("TIM6.master".to_string(), "1".to_string()),
            ("TIM6.NbrOfConversionFlag".to_string(), "1".to_string()),
            ("TIM6.AHBFreq_Value".to_string(), "170000000".to_string()),
            ("TIM6.Empty".to_string(), "null".to_string()),
            ("TIM6.Triple".to_string(), "null|null|null".to_string()),
            (
                "TIM6.Channel-0#ChannelRegularConversion".to_string(),
                "1".to_string(),
            ),
        ];
        let mut tokens = vec![
            "Prescaler".to_string(),
            "Period".to_string(),
            "master".to_string(),
            "NbrOfConversionFlag".to_string(),
            "AHBFreq_Value".to_string(),
            "Empty".to_string(),
            "Triple".to_string(),
            "Channel-0#ChannelRegularConversion".to_string(),
        ];
        for index in 0..8 {
            tokens.push(format!("P{index:02}"));
            entries.push((format!("TIM6.P{index:02}"), "1".to_string()));
        }
        entries[0].1 = tokens.join(",");
        let file = ioc(&entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>());
        let projected = project_peripheral(&file, "TIM6");
        let notable = projected.notable_shown();
        assert_eq!(notable.len(), 10, "8 个填充键 + Prescaler + Period");
        assert_eq!(projected.notable_omitted, 0);
        for excluded in [
            "master",
            "NbrOfConversionFlag",
            "AHBFreq_Value",
            "Empty",
            "Triple",
            "Channel-0#ChannelRegularConversion",
        ] {
            assert!(!notable.contains_key(excluded), "{excluded} 不应进 notable");
        }
        assert!(notable.contains_key("Prescaler"));
        assert!(notable.contains_key("Period"));
    }

    #[test]
    fn notable_truncates_and_discloses_omitted() {
        let tokens: Vec<String> = (0..20).map(|i| format!("P{i:02}")).collect();
        let mut entries: Vec<(String, String)> =
            vec![("TIM6.IPParameters".to_string(), tokens.join(","))];
        for token in &tokens {
            entries.push((format!("TIM6.{token}"), "1".to_string()));
        }
        let file = ioc(&entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>());
        let projected = project_peripheral(&file, "TIM6");
        assert_eq!(projected.notable_shown().len(), NOTABLE_LIMIT);
        assert_eq!(projected.notable_omitted, 20 - NOTABLE_LIMIT);
    }

    #[test]
    fn clocks_three_columns_real_classification() {
        let file = ioc(&[
            ("RCC.IPParameters", "HSE_VALUE,AHBFreq_Value,PLL1_VCO"),
            ("RCC.HSE_VALUE", "8000000"),
            ("RCC.AHBFreq_Value", "170000000"),
            ("RCC.PLL1_VCO", "4000000"),
            ("RCC.userName", "RCC"),
        ]);
        let clocks = project_clocks(&file);
        assert_eq!(clocks.inputs, strings(&[("RCC.HSE_VALUE", "8000000")]));
        assert_eq!(clocks.derived.len(), 1);
        assert_eq!(clocks.derived["RCC.AHBFreq_Value"], json!(170000000));
        assert_eq!(
            clocks.unclassified,
            strings(&[("RCC.PLL1_VCO", "4000000")]),
            "名字里没有 Freq 的求解器输出必须进 unclassified，不能塞回 inputs"
        );
        assert!(
            !clocks.inputs.contains_key("RCC.IPParameters"),
            "索引键不是时钟键"
        );
        assert!(!clocks.inputs.contains_key("RCC.userName"));

        let issues = clock_key_unclassified_issues(&clocks);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, Severity::Warn);
        assert_eq!(issues[0].code, None, "warn ⇒ code=None");
        assert_eq!(issues[0].level(), "warn");
        assert_eq!(
            issues[0].detail_code,
            Some(ProjectionDetailCode::ClockKeyUnclassified)
        );
        assert_eq!(issues[0].target.as_deref(), Some("RCC.PLL1_VCO"));
    }

    #[test]
    fn clocks_derived_numeric_types() {
        let file = ioc(&[
            ("RCC.AHBFreq_Value", "170000000"),
            ("RCC.SlowFreq", "1.5"),
            ("RCC.WeirdFreq", "not-a-number"),
        ]);
        let clocks = project_clocks(&file);
        assert_eq!(clocks.derived["RCC.AHBFreq_Value"], json!(170000000));
        assert_eq!(clocks.derived["RCC.SlowFreq"], json!(1.5));
        assert_eq!(clocks.derived["RCC.WeirdFreq"], json!("not-a-number"));
    }

    #[test]
    fn keys_structure_predicate_has_teeth() {
        let valid = json!({
            "writable": {"Rank": "1"},
            "non_writable": {"AHBFreq_Value": "derived"},
            "dead": []
        });
        assert!(keys_structure_violations(&valid, Some(2)).is_empty());

        // 旧结构复现：`live` 必须被报
        let legacy = json!({
            "live": {"AHBFreq_Value": "170000000", "NbrOfConversionFlag": "1"},
            "writable": {},
            "non_writable": {},
            "dead": []
        });
        let found = keys_structure_violations(&legacy, None);
        assert!(found.iter().any(|item| item.contains("live")), "{found:?}");

        // 禁写键漏进 writable
        let leaked = json!({
            "writable": {"NbrOfConversionFlag": "1"},
            "non_writable": {},
            "dead": []
        });
        let found = keys_structure_violations(&leaked, Some(1));
        assert!(
            found.iter().any(|item| item.contains("禁写键")),
            "{found:?}"
        );

        // reason 闭集外
        let bad_reason = json!({
            "writable": {},
            "non_writable": {"Rank": "because"},
            "dead": []
        });
        let found = keys_structure_violations(&bad_reason, Some(1));
        assert!(found.iter().any(|item| item.contains("闭集")), "{found:?}");

        // live_keys 对账失败
        let mismatch = json!({
            "writable": {"Rank": "1"},
            "non_writable": {},
            "dead": []
        });
        let found = keys_structure_violations(&mismatch, Some(2));
        assert!(
            found.iter().any(|item| item.contains("≠ live_keys")),
            "{found:?}"
        );

        // 三栏相交（dead 带实例前缀也要先剥掉再比）
        let overlap = json!({
            "writable": {"Rank": "1"},
            "non_writable": {"Rank": "unverified"},
            "dead": ["ADC1.Rank"]
        });
        let found = keys_structure_violations(&overlap, Some(2));
        assert!(
            found.iter().any(|item| item.contains("同时在")),
            "{found:?}"
        );

        // 缺栏
        let found = keys_structure_violations(&json!({"writable": {}}), None);
        assert!(
            found
                .iter()
                .any(|item| item.contains("非_writable") || item.contains("缺 `")),
            "{found:?}"
        );
    }

    #[test]
    fn unbacked_reason_predicate_has_teeth() {
        let keys = json!({
            "writable": {},
            "non_writable": {
                "NbrOfConversionFlag": "derived",
                "AHBFreq_Value": "derived",
                "QaProbeFlag": "unverified",
                "QaNowhere": "bookkeeping"
            },
            "dead": []
        });
        let must = REASONS_MUST_HAVE_EVIDENCE;
        let found =
            unbacked_reason_violations(&keys, &HARD_REJECT_EXACT, &HARD_REJECT_SUFFIXES, &must);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("QaNowhere"), "{found:?}");
        // 变异：同一份输入把 QaNowhere 降成 unverified 后必须不报
        let fixed = json!({
            "writable": {},
            "non_writable": {"QaNowhere": "unverified"},
            "dead": []
        });
        assert!(
            unbacked_reason_violations(&fixed, &HARD_REJECT_EXACT, &HARD_REJECT_SUFFIXES, &must)
                .is_empty()
        );
    }

    #[test]
    fn rejected_matcher_semantics() {
        let probe = "FabricatedKeyFreq_VALUE";
        let after_delete = ["Freq_Value", "Freq"];
        assert!(
            rejected_key_hit(probe, &[], &after_delete),
            "IGNORECASE 必须生效"
        );
        let with_both = ["Freq_Value", "Freq_VALUE", "Freq"];
        assert_eq!(
            rejected_key_matches(probe, &[], &with_both).len(),
            1,
            "同一条规则的两种拼法不是双重依据"
        );
        assert!(
            !rejected_key_hit("Master", &["master"], &[]),
            "精确名区分大小写"
        );
        assert!(rejected_key_hit("master", &["master"], &[]));
        assert!(
            !rejected_key_hit(&format!("{probe}x"), &[], &after_delete),
            "只匹配名字末尾的连续段"
        );
        assert!(rejected_key_hit("NbrOfConversionFlag", &[], &["Flag"]));
    }

    #[test]
    fn pointed_naming_predicate_two_directions() {
        let must = REASONS_MUST_HAVE_EVIDENCE;
        let mut non_writable = BTreeMap::new();
        non_writable.insert(
            "NbrOfConversionFlag".to_string(),
            NonWritableReason::Derived,
        );
        non_writable.insert("AHBFreq_Value".to_string(), NonWritableReason::Derived);
        non_writable.insert("master".to_string(), NonWritableReason::Unverified);
        assert!(
            pointed_naming_violations(
                &non_writable,
                &HARD_REJECT_EXACT,
                &HARD_REJECT_SUFFIXES,
                &must
            )
            .is_empty()
        );

        // 方向①：有表 A 依据却标 unverified
        let mut broken = BTreeMap::new();
        broken.insert(
            "QaProbeFreq_VALUE".to_string(),
            NonWritableReason::Unverified,
        );
        let found =
            pointed_naming_violations(&broken, &HARD_REJECT_EXACT, &HARD_REJECT_SUFFIXES, &must);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("QaProbeFreq_VALUE"));

        // 方向②：无依据却标 derived
        let mut broken = BTreeMap::new();
        broken.insert(
            "QaNowhereRegistered".to_string(),
            NonWritableReason::Derived,
        );
        let found =
            pointed_naming_violations(&broken, &HARD_REJECT_EXACT, &HARD_REJECT_SUFFIXES, &must);
        assert_eq!(found.len(), 1, "{found:?}");
    }

    #[test]
    fn unnamed_flag_predicate_has_teeth() {
        let probes = ["QaProbeFlag", "QaProbeNb"];
        let compliant = json!({
            "instance": "TIM6",
            "keys": {
                "writable": {"Prescaler": "1"},
                "non_writable": {"QaProbeFlag": "unverified", "QaProbeNb": "unverified"},
                "dead": []
            }
        });
        assert!(unnamed_flag_reason_violations(&compliant, &probes).is_empty());

        let forged = json!({
            "instance": "TIM6",
            "keys": {
                "writable": {"Prescaler": "1"},
                "non_writable": {"QaProbeFlag": "derived", "QaProbeNb": "unverified"},
                "dead": []
            }
        });
        let found = unnamed_flag_reason_violations(&forged, &probes);
        assert_eq!(found.len(), 1, "只报冒领 derived 的 QaProbeFlag：{found:?}");
        assert!(found[0].contains("QaProbeFlag"));

        let writable = json!({
            "keys": {"writable": {"QaProbeFlag": "1"}, "non_writable": {}, "dead": []}
        });
        let found = unnamed_flag_reason_violations(&writable, &probes);
        assert!(
            found.iter().any(|item| item.contains("writable")),
            "{found:?}"
        );
    }

    #[test]
    fn clocks_vs_peripherals_predicate_has_teeth() {
        let clocks = json!({
            "inputs": {"RCC.HSE_VALUE": "8", "RCC.PLLM": "16"},
            "derived": {"RCC.AHBFreq_Value": 1},
            "unclassified": {}
        });
        // 一致：writable 与 inputs 对齐后相等
        let rcc = json!({
            "writable": {"HSE_VALUE": "8", "PLLM": "16"},
            "non_writable": {"AHBFreq_Value": "derived", "master": "unverified"}
        });
        assert!(clocks_vs_peripheral_violations(&clocks, &rcc).is_empty());

        // 变异：peripherals 侧少一个 PLLM
        let rcc = json!({
            "writable": {"HSE_VALUE": "8"},
            "non_writable": {"AHBFreq_Value": "derived"}
        });
        let found = clocks_vs_peripheral_violations(&clocks, &rcc);
        assert!(found.iter().any(|item| item.contains("PLLM")), "{found:?}");

        // 变异：derived 侧少一个键
        let rcc = json!({
            "writable": {"HSE_VALUE": "8", "PLLM": "16"},
            "non_writable": {}
        });
        let found = clocks_vs_peripheral_violations(&clocks, &rcc);
        assert!(
            found.iter().any(|item| item.contains("AHBFreq_Value")),
            "{found:?}"
        );
    }

    #[test]
    fn live_keys_drop_predicate_has_teeth() {
        let base = json!({
            "live_keys": 3,
            "keys": {
                "writable": {"Prescaler": "1", "PeriodNoDither": "84"},
                "non_writable": {},
                "dead": []
            }
        });
        let mutated = json!({
            "live_keys": 2,
            "keys": {
                "writable": {"Prescaler": "1"},
                "non_writable": {},
                "dead": []
            }
        });
        assert!(live_keys_drop_violations(&base, &mutated, "PeriodNoDither").is_empty());

        // 典型错法：live_keys 当成白名单 token 数 ⇒ 删了值仍算 3，键还在 writable
        let forged = json!({
            "live_keys": 3,
            "keys": {
                "writable": {"Prescaler": "1", "PeriodNoDither": "84"},
                "non_writable": {},
                "dead": []
            }
        });
        let found = live_keys_drop_violations(&base, &forged, "PeriodNoDither");
        assert!(
            found.iter().any(|item| item.contains("恰好减 1")),
            "{found:?}"
        );
        assert!(
            found.iter().any(|item| item.contains("writable")),
            "{found:?}"
        );
    }

    #[test]
    fn modes_xml_missing_targets_differential() {
        let used = vec!["ADC1".to_string(), "TIM6".to_string()];
        let by_instance = BTreeMap::from([
            ("ADC1".to_string(), ("ADC".to_string(), "v1".to_string())),
            ("TIM6".to_string(), ("TIM".to_string(), "v2".to_string())),
        ]);
        // ADC 的 Modes 不可用 ⇒ 只有 ADC1 出声
        let missing = modes_xml_missing_targets(&used, &by_instance, |name, _| name != "ADC");
        assert_eq!(missing, vec!["ADC1".to_string()]);
        // 全部可用 ⇒ 0 条（对照）
        assert!(modes_xml_missing_targets(&used, &by_instance, |_, _| true).is_empty());
        // 不在 by_instance 的实例不出声（未知实例归 ip_not_in_mcu）
        let not_known = BTreeMap::new();
        assert!(modes_xml_missing_targets(&used, &not_known, |_, _| false).is_empty());
    }

    #[test]
    fn modes_xml_missing_issue_metadata() {
        let by_instance =
            BTreeMap::from([("ADC1".to_string(), ("ADC".to_string(), "v1".to_string()))]);
        let issues = modes_xml_missing_issues(&["ADC1".to_string()], &by_instance, |_, _| false);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, Severity::Warn);
        assert_eq!(issues[0].code, None, "warn ⇒ code=None");
        assert_eq!(issues[0].level(), "warn");
        assert_eq!(
            issues[0].detail_code,
            Some(ProjectionDetailCode::ModesXmlMissing)
        );
        assert_eq!(issues[0].target.as_deref(), Some("ADC1"));
        assert!(issues[0].message.contains("ADC-v1_Modes.xml"));
    }

    #[test]
    fn db_not_loaded_is_explicit_warn_not_silent_pass() {
        let issue = db_not_loaded_issue();
        assert_eq!(issue.severity, Severity::Warn);
        assert_eq!(issue.code, None);
        assert_eq!(issue.detail_code, None, "DB 未装载不是 §10.10.4 的两值闭集");
        assert!(issue.message.contains("NOT RUN"));
    }

    #[test]
    fn clock_whitelist_dual_read_has_teeth() {
        let doc: BTreeSet<String> = CLOCK_INPUT_KEYS.iter().map(|k| k.to_string()).collect();
        assert!(clock_whitelist_drift(&doc, Some(11)).is_empty());

        let mut missing = doc.clone();
        missing.remove("PLLM");
        let found = clock_whitelist_drift(&missing, Some(missing.len()));
        assert!(
            found.iter().any(|item| item.contains("实现有、文档无")),
            "{found:?}"
        );

        let mut extra = doc.clone();
        extra.insert("GHOST".to_string());
        let found = clock_whitelist_drift(&extra, Some(11));
        assert!(
            found.iter().any(|item| item.contains("文档有、实现无")),
            "{found:?}"
        );
        assert!(found.iter().any(|item| item.contains("自称 11")));
    }

    #[test]
    fn peripheral_json_exposes_new_fields_only() {
        let file = ioc(&[
            ("ADC1.IPParameters", "Rank,AHBFreq_Value"),
            ("ADC1.Rank", "1"),
            ("ADC1.AHBFreq_Value", "170000000"),
            ("ADC1.CommonPathInternal", "x"),
        ]);
        let projected = project_peripheral(&file, "ADC1");
        let json = projected.to_json();
        assert_eq!(json["live_keys"], json!(2));
        assert_eq!(json["dead_keys"], json!(1));
        assert!(json["keys"]["writable"].is_object());
        assert!(json["keys"]["non_writable"].is_object());
        assert!(json["keys"]["dead"].is_array());
        assert!(json["notable_map"].is_object());
        assert_eq!(json["notable_map"]["Rank"], json!("1"));
        assert!(
            json.get("notable").is_none(),
            "旧字段由调用方保留，新字段不重复定义"
        );
    }
}
