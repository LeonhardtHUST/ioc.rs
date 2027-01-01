//! 值域 / 白名单（B2 / T-R2-05）——`<IP>.IPParameters` 与 `<PIN>.GPIOParameters`
//! 是同一类「加载白名单陷阱」的两侧：值行写了但 token 没列 ⇒ 加载时被静默丢弃。
//!
//! B5 前置：KO 白名单两段判据与 derived-whitelist 5 族常量在此登记，
//! 完整值域表（`bad_value`）需 B5 接入 `ioc-db` 的 Modes `<PossibleValue>` 后展开。

use crate::{Issue, Model};
use ioc_db::DbIndex;
use std::collections::{BTreeMap, BTreeSet};

/// 引脚级「非参数」后缀（不是 GPIOParameters 白名单成员）。
pub const PIN_NON_PARAM_SUFFIXES: &[&str] = &[
    "Signal",
    "Mode",
    "Locked",
    "TagName",
    "GPIOParameters",
    "Resettable",
    "Stacked",
    "ContextOwner",
    "ContextOwnerPin",
    "SecureElements",
    "LockedElements",
];

pub const IPPARAM_EXEMPT: &[&str] = &[
    "IPParameters",
    "IPParametersWithoutCheck",
    "userName",
    "LockedElements",
    "SecureElements",
    "SecureLockedElements",
];

/// KO 白名单两段判据的族名（B5 接入 apply 时使用；本批只登记常量）。
pub const KO_WHITELIST_FAMILIES: &[&str] = &["RCC", "GPIO", "NVIC", "DMA", "ADC"];

/// derived-whitelist 5 族（B5 / `ioc-txn/src/whitelist.rs` 对齐）。
pub const DERIVED_WHITELIST_FAMILIES: [&str; 5] = ["RCC", "GPIO", "NVIC", "DMA", "TIM"];

/// `<PIN>.GPIOParameters` → 参数白名单集合。
pub(crate) fn gpio_param_index(model: &Model) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (key, value) in &model.props {
        let Some(pin) = key.strip_suffix(".GPIOParameters") else {
            continue;
        };
        let set = out.entry(pin.to_string()).or_default();
        for token in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            set.insert(token.to_string());
        }
    }
    out
}

/// `<IP>.IPParameters` 的 token 列表（缺失返回 `None`）。
pub(crate) fn ip_tokens(model: &Model, instance: &str) -> Option<Vec<String>> {
    let raw = model.get(&format!("{instance}.IPParameters"))?;
    Some(
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// `dead_key`（error）：只对**真正生效**的 IP（`Mcu.IPNb` 截断后的 `ip_set`）判定。
///
pub(crate) fn dead_keys(model: &Model) -> Vec<Issue> {
    let mut out = Vec::new();
    for instance in &model.ip_set {
        let Some(tokens) = ip_tokens(model, instance) else {
            continue;
        };
        let prefix = format!("{instance}.");
        for key in model.props.keys() {
            let Some(suffix) = key.strip_prefix(&prefix) else {
                continue;
            };
            if IPPARAM_EXEMPT.contains(&suffix) {
                continue;
            }
            if !tokens.iter().any(|t| t == suffix) {
                out.push(Issue::new(
                    "dead_key",
                    key.clone(),
                    format!(
                        "{suffix} 未列入 {instance}.IPParameters，加载时被忽略（值写了但不会生效）"
                    ),
                ));
            }
        }
    }
    out
}

/// `pin_dead_param`（error）：`<PIN>.<suffix>` 未列入 `<PIN>.GPIOParameters`。
pub(crate) fn pin_dead_params(model: &Model) -> Vec<Issue> {
    let mut out = Vec::new();
    for (pin, whitelist) in gpio_param_index(model) {
        let prefix = format!("{pin}.");
        for key in model.props.keys() {
            let Some(suffix) = key.strip_prefix(&prefix) else {
                continue;
            };
            if PIN_NON_PARAM_SUFFIXES.contains(&suffix) || whitelist.contains(suffix) {
                continue;
            }
            out.push(Issue::new(
                "pin_dead_param",
                key.clone(),
                format!("{suffix} 未列入 {pin}.GPIOParameters 白名单，加载时被丢弃"),
            ));
        }
    }
    out
}

///
/// **D6（QA-B2 §2）分类结论**：
/// - `ip_not_in_mcu`（warn）与 `missing_index`（error）**不依赖值域表**，只需
///   `Mcu.Name → MCU XML 的 <IP InstanceName/Name/Version>` 与
///   `IP → <name>-<version>_Modes.xml 的 <RefMode>/<RefParameter>`；本批已接线。
/// - `bad_value`（warn）**确需** `<PossibleValue>` 枚举值域表，按 ARCH §5.3 归
///   B5 前置，已在 `IMPL-R2F.md` 遗留项登记，不在此猜测产出。
///
pub(crate) fn db_bridge(model: &Model, db: &DbIndex) -> Vec<Issue> {
    let mut out = Vec::new();
    if db.modes_count() == 0 {
        if !model.ip_set.is_empty() {
            out.push(Issue::new(
                "param_not_in_db",
                "ProjectManager.functionlistsort",
                "DB 未装载：值域 / param_not_in_db / ip_not_in_mcu 桥接本批跳过（B5 接入）",
            ));
        }
        return out;
    }

    let mcu_name = model.get("Mcu.Name").unwrap_or("").trim().to_string();
    // 生产判据与 inspect 相同：精确大小写解析（括号族名实名、唯一尾 x），
    // 未知与歧义都返回 None；旧 `DbIndex::mcu_ips` 的大小写不敏感兼容面
    // 留给其它调用方，不在这里复用。
    let resolved = db.resolve_mcu(&mcu_name);
    let Some(resolved) = resolved else {
        out.push(Issue::new(
            "param_not_in_db",
            "Mcu.Name",
            format!("DB 未定位 MCU '{mcu_name}'，跳过 ip_not_in_mcu / missing_index 与值域校验"),
        ));
        return out;
    };
    let mcu_ips = resolved.ips();
    let by_instance: BTreeMap<&str, &ioc_db::mcu::McuIp> = mcu_ips
        .iter()
        .filter(|ip| !ip.instance.is_empty())
        .map(|ip| (ip.instance.as_str(), ip))
        .collect();

    for inst in &model.ip_set {
        let Some(ip_def) = by_instance.get(inst.as_str()) else {
            out.push(Issue::new(
                "ip_not_in_mcu",
                "Mcu.IP",
                format!("Mcu.IP 里出现 {inst}，但 {mcu_name} 的 XML 未定义该实例"),
            ));
            continue;
        };
        // missing_index：无 <inst>.IPParameters，但该 IP 的 Modes 有 RefMode
        // （= 该 IP 使用参数索引），且存在属该 Modes 参数表的键 → 索引整行丢失。
        if model.get(&format!("{inst}.IPParameters")).is_some() {
            continue;
        }
        let modes_key = format!("{}-{}", ip_def.name, ip_def.version);
        let info = db.modes_info(&modes_key);
        if info.ref_modes.is_empty() {
            continue;
        }
        let prefix = format!("{inst}.");
        let mut orphans: Vec<String> = Vec::new();
        for key in model.props.keys() {
            let Some(suffix) = key.strip_prefix(&prefix) else {
                continue;
            };
            let pname = suffix.split('-').next().unwrap_or(suffix);
            if info.params.iter().any(|p| p == pname) {
                orphans.push(key.clone());
            }
        }
        if !orphans.is_empty() {
            out.push(Issue::new(
                "missing_index",
                format!("{inst}.IPParameters"),
                format!(
                    "{inst}.IPParameters 缺失（受影响 {} 个键，如 {}），加载时这些键全部被忽略",
                    orphans.len(),
                    orphans[0]
                ),
            ));
        }
    }
    out
}

/// 值域检查的公开入口（B5 会接 Modes XML 的 `PossibleValue` 集合）。
///
/// 本批只实现「枚举闭集」这一半：给定允许值集合，判断取值是否在内。
/// 返回 `true` 表示合法；空集合表示「无值域信息」，按合法处理，不误报。
pub fn value_in_domain(value: &str, allowed: &[&str]) -> bool {
    allowed.is_empty() || allowed.iter().any(|v| *v == value)
}

/// KO 白名单两段判据的第 1 段：键是否属于已知族。
pub fn is_ko_known_family(key: &str) -> bool {
    KO_WHITELIST_FAMILIES
        .iter()
        .any(|f| key.split('.').next().is_some_and(|p| p.eq_ignore_ascii_case(f)))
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
    fn dead_key_detects_token_removed_but_value_present() {
        let m = model(&[
            ("Mcu.IPNb", "1"),
            ("Mcu.IP0", "ADC1"),
            ("ADC1.IPParameters", "Rank,Channel"),
            ("ADC1.Rank", "1"),
            ("ADC1.ExternalTrigConv", "ADC_EXTERNALTRIG_T6_TRGO"),
        ]);
        let found = dead_keys(&m);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "dead_key");
        assert_eq!(found[0].key, "ADC1.ExternalTrigConv");
        assert_eq!(found[0].severity, crate::severity::Severity::Error);
    }

    #[test]
    fn structural_keys_are_exempt_from_dead_key() {
        let m = model(&[
            ("Mcu.IPNb", "1"),
            ("Mcu.IP0", "ADC1"),
            ("ADC1.IPParameters", "Rank"),
            ("ADC1.Rank", "1"),
            ("ADC1.userName", "x"),
            ("ADC1.LockedElements", "y"),
        ]);
        assert!(dead_keys(&m).is_empty());
    }

    #[test]
    fn out_of_range_ip_is_not_checked_for_dead_keys() {
        // D6：越界条目不生效，不应为它产出 dead_key。
        let m = model(&[
            ("Mcu.IPNb", "1"),
            ("Mcu.IP0", "ADC1"),
            ("Mcu.IP1", "TIM6"),
            ("TIM6.IPParameters", "Prescaler"),
            ("TIM6.Period", "999"),
        ]);
        assert!(dead_keys(&m).is_empty());
    }

    #[test]
    fn pin_dead_param_detects_missing_whitelist_token() {
        let m = model(&[
            ("PC2.GPIOParameters", "GPIO_Label"),
            ("PC2.Speed", "GPIO_SPEED_FREQ_HIGH"),
            ("PC2.Mode", "GPIO_Output"),
        ]);
        let found = pin_dead_params(&m);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "pin_dead_param");
        assert_eq!(found[0].key, "PC2.Speed");
    }

    #[test]
    fn value_in_domain_is_conservative() {
        assert!(value_in_domain("A", &["A", "B"]));
        assert!(!value_in_domain("C", &["A", "B"]));
        assert!(value_in_domain("anything", &[]));
    }

    #[test]
    fn db_bridge_enters_instance_validation_for_resolved_names_and_degrades_others() {
        let root = std::env::temp_dir().join(format!(
            "iocrs_whitelist_alias_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let db_dir = root.join("db");
        std::fs::create_dir_all(db_dir.join("mcu/IP")).unwrap();
        let xml = br#"<Mcu><IP Name="ADC" Version="v1" InstanceName="ADC1"/></Mcu>"#;
        std::fs::write(db_dir.join("mcu/STM32G474V(B-C-E)Tx.xml"), xml).unwrap();
        // 两根歧义：`…VDTx` 与 `…VDTxX` 双边归一后同名。
        std::fs::write(db_dir.join("mcu/STM32L151VDTx.xml"), xml).unwrap();
        std::fs::write(db_dir.join("mcu/STM32L151VDTxX.xml"), xml).unwrap();
        std::fs::write(db_dir.join("mcu/rules.xml"), b"<Root/>").unwrap();
        std::fs::write(db_dir.join("mcu/IP/ADC-v1_Modes.xml"), b"<Modes/>").unwrap();
        let db = ioc_db::load(&db_dir).unwrap();
        assert!(db.modes_count() > 0);

        // 正例必须证明进入了逐实例校验：XML 只定义 ADC1，模型额外用了 TIM6。
        // 解析失败会走 param_not_in_db 早退，此处必红。
        for name in ["STM32G474VETx", "STM32G474VET", "STM32G474VETxx"] {
            let model = model(&[
                ("Mcu.Name", name),
                ("Mcu.IPNb", "2"),
                ("Mcu.IP0", "ADC1"),
                ("Mcu.IP1", "TIM6"),
            ]);
            let issues = db_bridge(&model, &db);
            let missing: Vec<&Issue> = issues
                .iter()
                .filter(|issue| issue.rule == "ip_not_in_mcu")
                .collect();
            assert_eq!(missing.len(), 1, "{name}: {issues:?}");
            assert!(missing[0].message.contains("TIM6"), "{name}: {issues:?}");
            assert!(missing[0].message.contains(name), "{name}: {issues:?}");
            assert!(
                issues.iter().all(|issue| issue.rule != "param_not_in_db"),
                "{name}: {issues:?}"
            );
        }

        // 解析失败的降级必须显式可见，且不得伪装成逐实例校验。
        for name in ["STM32L151VDT", "rules", "NOT_A_CHIP"] {
            let model = model(&[
                ("Mcu.Name", name),
                ("Mcu.IPNb", "1"),
                ("Mcu.IP0", "ADC1"),
            ]);
            let issues = db_bridge(&model, &db);
            assert!(
                issues
                    .iter()
                    .any(|issue| issue.rule == "param_not_in_db" && issue.key == "Mcu.Name"),
                "{name}: {issues:?}"
            );
            assert!(
                issues.iter().all(|issue| issue.rule != "ip_not_in_mcu"),
                "{name}: {issues:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
