//! `compatibility.xml` 索引（B2 / T-R2-02）。

use crate::xmlutil;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Compatibility {
    pub path: Option<PathBuf>,
    /// 文件头出现的 `Name` 属性值（家族/包名等，去重保序）。
    pub names: Vec<String>,
    pub element_count: usize,
}

/// 读取 compatibility.xml 头部建索引；文件不存在时返回空结构（不报错，
/// 便于在无 CubeMX 安装的 CI runner 上做静态校验）。
pub fn load(path: &Path) -> Compatibility {
    if !path.is_file() {
        return Compatibility::default();
    }
    let bytes = xmlutil::read_head(path, 65_536);
    let attrs = xmlutil::parse_attrs(&bytes);
    let mut names: Vec<String> = Vec::new();
    for (key, value) in attrs {
        if key.eq_ignore_ascii_case("Name") && !value.is_empty() && !names.contains(&value) {
            names.push(value);
        }
    }
    Compatibility {
        path: Some(path.to_path_buf()),
        names,
        element_count: xmlutil::element_names(&bytes).len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_yields_empty_compatibility() {
        let c = load(Path::new("does-not-exist-compatibility.xml"));
        assert!(c.path.is_none());
        assert!(c.names.is_empty());
    }
}
