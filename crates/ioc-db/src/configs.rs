//! Configuration index. Top-level and recursive file counts have different meanings.

use crate::xmlutil;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Configs {
    pub key: String,
    pub path: PathBuf,
    /// 文件头出现的顶层段落名（`element_names` 去重）。
    pub sections: Vec<String>,
}

pub fn file_key(file_name: &str) -> String {
    let stem = file_name.strip_suffix(".xml").unwrap_or(file_name);
    stem.strip_suffix("_Configs")
        .unwrap_or(stem)
        .to_string()
}

/// 递归收集 config 目录下全部 XML（确定性排序）。
pub fn xml_paths(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect(dir, &mut out);
    out.sort();
    out
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(reader) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = reader
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("xml") {
            out.push(path);
        }
    }
}

/// 从 XML 头抽取段落名（去重保序）。
pub fn parse_sections(bytes: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in xmlutil::element_names(bytes) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

pub fn index(config_dir: &Path) -> BTreeMap<String, Configs> {
    index_from_paths(&xml_paths(config_dir))
}

/// 从已收集的 XML 路径建索引（配合 `mcu::scan_db_tree` 避免重复目录遍历）。
pub fn index_from_paths(paths: &[PathBuf]) -> BTreeMap<String, Configs> {
    let mut out = BTreeMap::new();
    for path in paths {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let key = file_key(name);
        out.insert(
            key.clone(),
            Configs {
                key,
                path: path.clone(),
                sections: Vec::new(),
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_key_strips_configs_suffix() {
        assert_eq!(file_key("ADC_v1_Configs.xml"), "ADC_v1");
    }

    #[test]
    fn sections_are_deduplicated() {
        let xml = b"<Root><IP><IP><Mode/></IP></Root>";
        assert_eq!(parse_sections(xml), vec!["Root", "IP", "Mode"]);
    }
}
