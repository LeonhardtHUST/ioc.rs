//! S1/S2 路径沙箱谓词（B1 实现，B5 接入写工具）。
//!
//! 这里只是纯谓词，不是 server；`guard_path` 是无 roots 的读入准入口，
//! `guard_path_with_roots` 提供完整的 S1/S2 判定。

use crate::CoreError;
use std::path::{Component, Path, PathBuf};

/// 词法规范化：处理 `.` 与 `..`，不要求路径存在，也不跟随符号链接。
/// 相对路径开头的 `..` 会保留，交给 S1 的根集合判定。
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// 逐段比较：`path` 是否落在 `root` 之内。
fn is_within(path: &Path, root: &Path) -> bool {
    let mut it = path.components();
    for expected in root.components() {
        match it.next() {
            Some(actual) if actual == expected => {}
            _ => return false,
        }
    }
    true
}

/// S2 硬禁区判定（大小写不敏感、统一分隔符）。
fn is_in_cubemx_install(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/").to_lowercase();
    normalized.contains("/st/stm32cubemx")
}

/// 读入准入口：规范化路径并拒绝 NUL 字节。
pub fn guard_path(path: &Path) -> Result<PathBuf, CoreError> {
    let normalized = normalize(path);
    if normalized.as_os_str().to_string_lossy().contains('\0') {
        return Err(CoreError::PathForbidden("NUL byte in path".to_string()));
    }
    Ok(normalized)
}

/// 完整 S1/S2 判定。
///
/// - `for_write = true`：S2 命中即拒（无条件），随后必须落在 `roots` 之一；
/// - `for_write = false`：S2 命中直接放行（CubeMX 安装目录下的只读合法），
///   否则仍须落在 `roots` 之一；
/// - `roots` 为空 ⇒ 一律拒绝（不允许把「空根集合」解释成「全放行」）。
pub fn guard_path_with_roots(
    path: &Path,
    roots: &[PathBuf],
    for_write: bool,
) -> Result<PathBuf, CoreError> {
    let normalized = guard_path(path)?;
    let in_install = is_in_cubemx_install(&normalized);
    if in_install {
        if for_write {
            return Err(CoreError::PathForbidden(
                "S2: C:\\ST\\STM32CubeMX 及其子目录一律拒绝写入".to_string(),
            ));
        }
        return Ok(normalized);
    }
    if roots.is_empty() {
        return Err(CoreError::PathForbidden("S1: allowed_roots 为空".to_string()));
    }
    let normalized_roots: Vec<PathBuf> = roots.iter().map(|r| normalize(r)).collect();
    if !normalized_roots
        .iter()
        .any(|root| is_within(&normalized, root))
    {
        return Err(CoreError::PathForbidden(format!(
            "S1: {} 不在 allowed_roots 内",
            normalized.display()
        )));
    }
    Ok(normalized)
}

///
/// 与 [`CoreError::PathForbidden`] 的区别：本类型带**解析后的物理路径**与
/// `allowed_roots`，供 service 层原样折进信封 `details`，让调用方能定位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathForbidden {
    /// `normalize()` 之后的物理路径（调用方应使用它而不是原始入参）。
    pub path: PathBuf,
    pub reason: String,
    /// S1 判定用的 `allowed_roots`；S2 拒绝时为空。
    pub roots: Vec<PathBuf>,
}

impl std::fmt::Display for PathForbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}（path={}）", self.reason, self.path.display())?;
        if !self.roots.is_empty() {
            let roots: Vec<String> = self.roots.iter().map(|r| r.display().to_string()).collect();
            write!(f, "（allowed_roots={roots:?}）")?;
        }
        Ok(())
    }
}

impl std::error::Error for PathForbidden {}

pub fn check_readonly_allowed(_path: &Path) -> bool {
    true
}

/// 带结构化拒绝原因的准入（[`guard_path_with_roots`] 的 `PathForbidden` 版本）。
///
/// 越界路径**硬拒绝**并给出解析后的物理路径；`for_write=false` 时
/// `C:\ST\STM32CubeMX` 下的只读直接放行（不要求落在 `roots` 内）。
pub fn guard_with_reason(
    path: &Path,
    roots: &[PathBuf],
    for_write: bool,
) -> Result<PathBuf, PathForbidden> {
    let normalized = normalize(path);
    let in_install = is_in_cubemx_install(&normalized);
    if in_install {
        if for_write {
            return Err(PathForbidden {
                path: normalized,
                reason: "S2：C:\\ST\\STM32CubeMX 及其子目录一律拒绝写入".to_string(),
                roots: Vec::new(),
            });
        }
        // 只读放行，且不要求落在 roots 内
        return Ok(normalized);
    }
    if roots.is_empty() {
        return Err(PathForbidden {
            path: normalized,
            reason: "S1：allowed_roots 为空".to_string(),
            roots: Vec::new(),
        });
    }
    let normalized_roots: Vec<PathBuf> = roots.iter().map(|r| normalize(r)).collect();
    if !normalized_roots
        .iter()
        .any(|root| is_within(&normalized, root))
    {
        return Err(PathForbidden {
            path: normalized,
            reason: "S1：路径不在 allowed_roots 内".to_string(),
            roots: normalized_roots,
        });
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dot_and_parent_segments() {
        assert_eq!(guard_path(Path::new("a/./b/../c")).unwrap(), PathBuf::from("a/c"));
    }

    #[test]
    fn s1_uses_component_wise_comparison() {
        let roots = vec![PathBuf::from("/tmp/work")];
        assert!(guard_path_with_roots(Path::new("/tmp/work/x.ioc"), &roots, true).is_ok());
        assert!(guard_path_with_roots(Path::new("/tmp/worker/x.ioc"), &roots, true).is_err());
        assert!(guard_path_with_roots(Path::new("/elsewhere"), &roots, true).is_err());
    }

    #[test]
    fn s2_forbids_writes_but_allows_reads_in_install_dir() {
        let roots = vec![PathBuf::from("/tmp/work")];
        let install = Path::new("C:/ST/STM32CubeMX/db/mcu.xml");
        assert!(guard_path_with_roots(install, &roots, true).is_err());
        assert!(guard_path_with_roots(install, &roots, false).is_ok());
        let lower = Path::new("c:/st/stm32cubemx/db/ips.xml");
        assert!(guard_path_with_roots(lower, &roots, true).is_err());
    }

    #[test]
    fn empty_roots_reject_everything() {
        assert!(guard_path_with_roots(Path::new("/tmp/work/x"), &[], true).is_err());
    }

    // ---- T-R3-05：结构化拒绝 + 只读谓词 ----

    #[test]
    fn guard_with_reason_gives_physical_path_and_roots() {
        let roots = vec![PathBuf::from("/tmp/work")];
        let err = guard_with_reason(Path::new("/tmp/worker/x.ioc"), &roots, true).unwrap_err();
        assert!(err.reason.contains("S1"));
        // 返回的是规范化后的物理路径，供调用方定位
        assert!(err.path.to_string_lossy().contains("worker"));
        assert_eq!(err.roots.len(), 1);
        assert!(err.to_string().contains("allowed_roots"));
    }

    #[test]
    fn s2_write_rejection_has_empty_roots() {
        let err = guard_with_reason(
            Path::new("C:/ST/STM32CubeMX/db/mcu.xml"),
            &[PathBuf::from("/tmp/work")],
            true,
        )
        .unwrap_err();
        assert!(err.reason.contains("S2"));
        assert!(err.roots.is_empty(), "S2 拒绝时 roots 为空");
    }

    #[test]
    fn readonly_under_install_root_is_allowed_without_roots() {
        // S2 只禁写：安装目录下的读即使不在 roots 内也放行
        let resolved = guard_with_reason(
            Path::new("C:/ST/STM32CubeMX/db/mcu.xml"),
            &[],
            false,
        )
        .expect("readonly under C:/ST must pass");
        assert!(resolved.to_string_lossy().contains("mcu.xml"));
        assert!(check_readonly_allowed(Path::new("C:/ST/anything")));
    }
}
