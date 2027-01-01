//! `ParameterIndex` —— 参数白名单与值集合的严格同构（B1 / T-R1-05，D1）。
//!
//! 这里只做索引与判定，不改变 IocFile 的读入序；写出序仍由 `IocFile` 负责。
//!

use crate::IocFile;
use indexmap::IndexMap;
use std::collections::BTreeSet;

/// 参数索引：token 序 / 值集合 / GPIO 集合三张表。
#[derive(Debug, Clone, Default)]
pub struct ParameterIndex {
    tokens: IndexMap<String, Vec<String>>,
    values: IndexMap<String, IndexMap<String, String>>,
    /// 未经裁剪的原始参数键集合；同构判定必须用它，否则「有值但未声明」会被吞掉。
    all_value_keys: IndexMap<String, BTreeSet<String>>,
    gpio_sets: IndexMap<String, BTreeSet<String>>,
    /// 原始 `Mcu.IP<k>` 索引族（未截断），用于报告越界条目。
    ip_entries: Vec<(usize, String)>,
    /// `Mcu.IPNb` 计数键；`None` 表示缺失（此时保守全收）。
    ip_nb: Option<usize>,
    empty_tokens: Vec<String>,
    empty_values: IndexMap<String, String>,
}

/// 把逗号分隔的参数列表切成 token（去空白、丢空项）。
fn split_tokens(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// 把 `<field>` 解析成 `Mcu.IP<k>` 的索引（`IPNb` 不是数字，返回 `None`）。
fn ip_index(field: &str) -> Option<usize> {
    field.strip_prefix("IP")?.parse::<usize>().ok()
}

impl ParameterIndex {
    /// 从 `IocFile` 构造索引。键形如 `<prefix>.<field>`；`field` 为
    /// `IPParameters` / `GPIOParameters` 时单独归类，其余进入值集合。
    pub fn from_ioc(file: &IocFile) -> ParameterIndex {
        let mut index = ParameterIndex::default();

        // D6：先记下计数键与全部 Mcu.IP<k> 条目（含越界的），再按计数截断。
        index.ip_nb = file
            .get("Mcu.IPNb")
            .and_then(|v| v.trim().parse::<usize>().ok());
        let mut ip_entries: Vec<(usize, String)> = file
            .entries
            .iter()
            .filter_map(|(k, v)| {
                let (prefix, field) = k.split_once('.')?;
                if prefix != "Mcu" {
                    return None;
                }
                Some((ip_index(field)?, v.clone()))
            })
            .collect();
        ip_entries.sort_by_key(|(i, _)| *i);
        index.ip_entries = ip_entries;

        for (prefix, field, value) in file.entries.iter().filter_map(|(k, v)| {
            let (prefix, field) = k.split_once('.')?;
            Some((prefix, field, v))
        }) {
            match field {
                "IPParameters" => {
                    index
                        .tokens
                        .entry(prefix.to_string())
                        .or_default()
                        .extend(split_tokens(value));
                }
                "GPIOParameters" => {
                    index
                        .gpio_sets
                        .entry(prefix.to_string())
                        .or_default()
                        .extend(split_tokens(value));
                }
                _ => {
                    index
                        .values
                        .entry(prefix.to_string())
                        .or_default()
                        .insert(field.to_string(), value.clone());
                    index
                        .all_value_keys
                        .entry(prefix.to_string())
                        .or_default()
                        .insert(field.to_string());
                }
            }
        }

        // 值集合按 token 序重建，保证「白名单与值集合同构」时的顺序一致。
        for (ip, toks) in &index.tokens {
            let ordered: IndexMap<String, String> = toks
                .iter()
                .filter_map(|t| {
                    index
                        .values
                        .get(ip)
                        .and_then(|m| m.get(t))
                        .map(|v| (t.clone(), v.clone()))
                })
                .collect();
            index.values.insert(ip.clone(), ordered);
        }

        // D6：越界的 Mcu.IP<k> 在加载时已被丢弃，不得出现在值集合 / 原始键表里。
        if let Some(nb) = index.ip_nb {
            let out_of_range = |field: &str| ip_index(field).is_some_and(|k| k >= nb);
            if let Some(keys) = index.all_value_keys.get_mut("Mcu") {
                keys.retain(|k| !out_of_range(k));
            }
            if let Some(values) = index.values.get_mut("Mcu") {
                values.retain(|k, _| !out_of_range(k));
            }
        }
        index
    }

    pub fn in_use_ips(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (k, name) in &self.ip_entries {
            if self.ip_nb.is_some_and(|nb| *k >= nb) {
                continue;
            }
            if !out.contains(name) {
                out.push(name.clone());
            }
        }
        out
    }

    /// 越界条目（`k >= Mcu.IPNb`）的 (索引, 实例名)，用于点明「它其实被丢了」。
    pub fn out_of_range_ips(&self) -> Vec<(usize, String)> {
        match self.ip_nb {
            Some(nb) => self
                .ip_entries
                .iter()
                .filter(|(k, _)| *k >= nb)
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    }

    /// `Mcu.IPNb` 计数键（缺失为 `None`）。
    pub fn ip_nb(&self) -> Option<usize> {
        self.ip_nb
    }

    /// 返回 `ip` 的 IPParameters token 序（不存在时为空切片）。
    pub fn tokens(&self, ip: &str) -> &[String] {
        self.tokens.get(ip).map(Vec::as_slice).unwrap_or(&self.empty_tokens)
    }

    /// 返回 `ip` 的参数值集合（键按 token 序，不存在时为空表）。
    pub fn value_set(&self, ip: &str) -> &IndexMap<String, String> {
        self.values.get(ip).unwrap_or(&self.empty_values)
    }

    /// 白名单与值集合是否严格同构：
    /// token 无重复、每个 token 都有对应值、且没有未声明的参数键。
    pub fn is_isomorphic(&self, ip: &str) -> bool {
        let toks = self.tokens(ip);
        if toks.is_empty() {
            return false;
        }
        let declared: BTreeSet<&String> = toks.iter().collect();
        if declared.len() != toks.len() {
            return false;
        }
        // 必须用原始键集合，不能用按 token 序裁剪后的 value_set，
        // 否则「有实际值但没进白名单」的键会被静默吞掉。
        let Some(all) = self.all_value_keys.get(ip) else {
            return false;
        };
        let actual: BTreeSet<&String> = all.iter().collect();
        declared == actual
    }

    /// 返回 `GPIOParameters` 的集合视图（顺序无关）。
    pub fn gpio_set(&self, prefix: &str) -> Option<&BTreeSet<String>> {
        self.gpio_sets.get(prefix)
    }

    /// 两个前缀的 `GPIOParameters` 是否为同一集合（同集合不同序判等）。
    pub fn gpio_set_eq(&self, a: &str, b: &str) -> bool {
        match (self.gpio_set(a), self.gpio_set(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        }
    }

    /// RCC 例外：`IPParameters` 的 token 必须是字母序。
    pub fn rcc_is_alpha_sorted(&self, ip: &str) -> bool {
        let toks = self.tokens(ip);
        if toks.is_empty() {
            return false;
        }
        toks.windows(2).all(|w| w[0] <= w[1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_with(entries: &[(&str, &str)]) -> IocFile {
        let mut f = IocFile::new();
        for (k, v) in entries {
            f.insert((*k).to_string(), (*v).to_string());
        }
        f
    }

    #[test]
    fn token_order_and_value_set_are_isomorphic() {
        let f = file_with(&[
            ("ADC1.IPParameters", "Rank,Channel,SamplingTime"),
            ("ADC1.SamplingTime", "ADC_SAMPLETIME_6CYCLES_5"),
            ("ADC1.Rank", "1"),
            ("ADC1.Channel", "ADC_CHANNEL_1"),
        ]);
        let idx = ParameterIndex::from_ioc(&f);
        assert_eq!(idx.tokens("ADC1"), &["Rank", "Channel", "SamplingTime"]);
        assert_eq!(idx.value_set("ADC1").get("Rank").map(String::as_str), Some("1"));
        assert_eq!(
            idx.value_set("ADC1").keys().collect::<Vec<_>>(),
            vec!["Rank", "Channel", "SamplingTime"]
        );
        assert!(idx.is_isomorphic("ADC1"));
    }

    #[test]
    fn missing_value_and_extra_key_break_isomorphism() {
        let missing = file_with(&[
            ("ADC1.IPParameters", "Rank,Channel"),
            ("ADC1.Rank", "1"),
        ]);
        assert!(!ParameterIndex::from_ioc(&missing).is_isomorphic("ADC1"));

        let extra = file_with(&[
            ("ADC1.IPParameters", "Rank"),
            ("ADC1.Rank", "1"),
            ("ADC1.Undeclared", "x"),
        ]);
        assert!(!ParameterIndex::from_ioc(&extra).is_isomorphic("ADC1"));

        let duplicate = file_with(&[
            ("ADC1.IPParameters", "Rank,Rank"),
            ("ADC1.Rank", "1"),
        ]);
        assert!(!ParameterIndex::from_ioc(&duplicate).is_isomorphic("ADC1"));
    }

    #[test]
    fn gpio_parameters_compare_as_a_set() {
        let f = file_with(&[
            ("PA0.GPIOParameters", "PinState,GPIO_Label"),
            ("PA1.GPIOParameters", "GPIO_Label,PinState"),
            ("PA2.GPIOParameters", "PinState"),
        ]);
        let idx = ParameterIndex::from_ioc(&f);
        assert!(idx.gpio_set_eq("PA0", "PA1"));
        assert!(!idx.gpio_set_eq("PA0", "PA2"));
        assert_eq!(idx.gpio_set("PA0").unwrap().len(), 2);
    }

    #[test]
    fn rcc_parameters_are_alpha_sorted() {
        let sorted = file_with(&[
            ("RCC.IPParameters", "AHBFreq_Value,APB1Freq_Value,HSE_VALUE"),
            ("RCC.AHBFreq_Value", "1"),
            ("RCC.APB1Freq_Value", "2"),
            ("RCC.HSE_VALUE", "3"),
        ]);
        assert!(ParameterIndex::from_ioc(&sorted).rcc_is_alpha_sorted("RCC"));

        let unsorted = file_with(&[
            ("RCC.IPParameters", "HSE_VALUE,AHBFreq_Value"),
            ("RCC.HSE_VALUE", "3"),
            ("RCC.AHBFreq_Value", "1"),
        ]);
        assert!(!ParameterIndex::from_ioc(&unsorted).rcc_is_alpha_sorted("RCC"));
    }

    #[test]
    fn unknown_ip_returns_empty_views() {
        let idx = ParameterIndex::from_ioc(&IocFile::new());
        assert!(idx.tokens("NOPE").is_empty());
        assert!(idx.value_set("NOPE").is_empty());
        assert!(!idx.is_isomorphic("NOPE"));
        assert!(!idx.rcc_is_alpha_sorted("NOPE"));
        assert!(idx.gpio_set("NOPE").is_none());
    }

    #[test]
    fn d6_out_of_range_mcu_ip_entries_are_dropped() {
        let mut f = IocFile::new();
        f.insert("Mcu.IPNb".to_string(), "5".to_string());
        for (k, name) in [
            (0, "ADC1"),
            (1, "DMA"),
            (2, "GPIO"),
            (3, "NVIC"),
            (4, "RCC"),
            (5, "TIM6"),
        ] {
            f.insert(format!("Mcu.IP{k}"), name.to_string());
        }
        let idx = ParameterIndex::from_ioc(&f);
        assert_eq!(idx.ip_nb(), Some(5));
        assert_eq!(idx.in_use_ips(), vec!["ADC1", "DMA", "GPIO", "NVIC", "RCC"]);
        assert_eq!(idx.out_of_range_ips(), vec![(5, "TIM6".to_string())]);
        // value_set("Mcu") 只保留生效条目（QA 观测的 IP5 不再出现）。
        let keys: Vec<&String> = idx.value_set("Mcu").keys().collect();
        assert!(keys.contains(&&"IP0".to_string()));
        assert!(keys.contains(&&"IP4".to_string()));
        assert!(!keys.contains(&&"IP5".to_string()));
        assert!(keys.contains(&&"IPNb".to_string()));
    }

    #[test]
    fn d6_missing_ipnb_conservatively_keeps_all() {
        let mut f = IocFile::new();
        f.insert("Mcu.IP0".to_string(), "ADC1".to_string());
        f.insert("Mcu.IP1".to_string(), "TIM6".to_string());
        let idx = ParameterIndex::from_ioc(&f);
        assert_eq!(idx.ip_nb(), None);
        assert_eq!(idx.in_use_ips(), vec!["ADC1", "TIM6"]);
        assert!(idx.out_of_range_ips().is_empty());
        assert_eq!(idx.value_set("Mcu").len(), 2);
    }
}
