//! Clock XML topology index. Count XML entries separately from other files.

use crate::xmlutil;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct ClockTree {
    pub key: String,
    pub path: PathBuf,
    /// 文件头出现的元素名（时钟树节点类型，去重保序）。
    pub node_types: Vec<String>,
}

/// 递归收集 clock 目录下全部 XML（确定性排序）。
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

pub fn parse_node_types(bytes: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in xmlutil::element_names(bytes) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

pub fn index(clock_dir: &Path) -> BTreeMap<String, ClockTree> {
    index_from_paths(&xml_paths(clock_dir))
}

/// 从已收集的 XML 路径建索引（配合 `mcu::scan_db_tree` 避免重复目录遍历）。
pub fn index_from_paths(paths: &[PathBuf]) -> BTreeMap<String, ClockTree> {
    let mut out = BTreeMap::new();
    for path in paths {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        out.insert(
            stem.to_string(),
            ClockTree {
                key: stem.to_string(),
                path: path.clone(),
                node_types: Vec::new(),
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_types_deduplicated() {
        let xml = b"<ClockTree><Input><Output/><Input/></ClockTree>";
        assert_eq!(parse_node_types(xml), vec!["ClockTree", "Input", "Output"]);
    }
}
