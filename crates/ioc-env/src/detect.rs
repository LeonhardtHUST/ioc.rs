//! 四个探测点：`cubemx`（安装根 + 版本）、`db`（`db/package.xml` 的 `DB.x.y.z`）、
//! `cubeide`（`STM32CubeIDE_*` 目录，多版本取最大）、`firmware_packages`
//! （`STM32Cube_FW_<家族>_V<版本>` 目录名）。
//!
//! **零 JVM、零写盘**：只读文件系统（`.installationinformation`、`package.xml`、
//! 目录名），不启动任何进程、不创建任何文件。
//!

use std::path::{Path, PathBuf};

/// 默认 CubeMX 安装根。
#[cfg(target_os = "linux")]
pub const DEFAULT_CUBEMX_ROOT: &str = "/opt/st/STM32CubeMX";
#[cfg(not(target_os = "linux"))]
pub const DEFAULT_CUBEMX_ROOT: &str = r"C:\ST\STM32CubeMX";
/// 默认 CubeIDE 安装根（`C:\ST`，其下有 `STM32CubeIDE_<ver>` 目录）。
#[cfg(target_os = "linux")]
pub const DEFAULT_CUBEIDE_ROOT: &str = "/opt/st";
#[cfg(not(target_os = "linux"))]
pub const DEFAULT_CUBEIDE_ROOT: &str = r"C:\ST";
pub const DB_VERSION_TARGET: &str = "DB.6.0.181";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    pub cubemx_root: String,
    pub cubemx_version: Option<String>,
    pub db_version: Option<String>,
    pub firmware_packages: Vec<String>,
    pub cubeide_version: Option<String>,
    pub cubeide_root: Option<String>,
    pub firmware_root: String,
}

fn env_override(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        std::env::var(key)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

/// 读 `.installationinformation` 里的 `SetupSTM32CubeMX-<ver>`。
pub fn cubemx_version(home: &Path) -> Option<String> {
    if let Some(v) = env_override(&["STM32CUBEMX_VERSION", "CUBEMX_VERSION"]) {
        return Some(v);
    }
    let bytes = std::fs::read(home.join(".installationinformation")).ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let marker = "SetupSTM32CubeMX-";
    let pos = text.find(marker)?;
    let rest = &text[pos + marker.len()..];
    let version: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let version = version.trim_end_matches('.').to_string();
    if version.is_empty() {
        None
    } else {
        Some(version)
    }
}

/// 读 `<home>/db/package.xml` 的 `Release="DB.x.y.z"`。
pub fn db_version(home: &Path) -> Option<String> {
    if let Some(v) = env_override(&["STM32CUBEMX_DB_VERSION", "CUBEMX_DB_VERSION"]) {
        return Some(v);
    }
    let text = std::fs::read_to_string(home.join("db").join("package.xml")).ok()?;
    let marker = "Release=\"DB";
    let pos = text.find(marker)?;
    let rest = &text[pos + "Release=\"".len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// `STM32Cube_FW_<家族字母数字>_V<数字.数字...>` 目录名判据。
fn is_firmware_package(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("STM32Cube_FW_") else {
        return false;
    };
    let Some(vpos) = rest.rfind("_V") else {
        return false;
    };
    let (family, version) = (&rest[..vpos], &rest[vpos + 2..]);
    !family.is_empty()
        && family.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && !version.is_empty()
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// 列出已安装固件包（排序）。
pub fn firmware_packages(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Ok(reader) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in reader.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // Reject irrelevant names before querying the path. Keep Path::is_dir
        // for candidates: directory links are accepted, dangling links aren't.
        if is_firmware_package(&name) && entry.path().is_dir() {
            out.push(name.into_owned());
        }
    }
    out.sort();
    out
}

fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

/// 返回 `(版本, 安装目录)`；多版本取最大，没装则 `(None, None)`。
pub fn cubeide_version(root: &Path) -> (Option<String>, Option<PathBuf>) {
    let override_version = env_override(&["STM32CUBEIDE_VERSION", "CUBEIDE_VERSION"]);
    let mut best: Option<((u64, u64, u64), String, PathBuf)> = None;
    if let Ok(reader) = std::fs::read_dir(root) {
        for entry in reader.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(version) = name.strip_prefix("STM32CubeIDE_") else {
                continue;
            };
            let Some(key) = parse_version(version) else {
                continue;
            };
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let inner = path.join("STM32CubeIDE");
            let target = if inner.is_dir() { inner } else { path };
            if best.as_ref().map(|b| key > b.0).unwrap_or(true) {
                best = Some((key, version.to_string(), target));
            }
        }
    }
    match (override_version, best) {
        (Some(v), Some(b)) => (Some(v), Some(b.2)),
        (Some(v), None) => (Some(v), None),
        (None, Some(b)) => (Some(b.1), Some(b.2)),
        (None, None) => (None, None),
    }
}

fn default_firmware_root() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(path) = std::env::var_os("IOCRS_FIRMWARE_REPOSITORY").map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return path;
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        return PathBuf::from(home).join("STM32Cube").join("Repository");
    }
    PathBuf::from(".")
}

/// 可注入三个根的探测（单测用）。
pub fn detect_with(
    cubemx_root: &str,
    firmware_root: Option<&str>,
    cubeide_root: &str,
) -> Environment {
    let home = Path::new(cubemx_root);
    let firmware = firmware_root
        .map(PathBuf::from)
        .unwrap_or_else(default_firmware_root);
    let (ide_version, ide_root) = cubeide_version(Path::new(cubeide_root));
    Environment {
        cubemx_root: cubemx_root.to_string(),
        cubemx_version: cubemx_version(home),
        db_version: db_version(home),
        firmware_packages: firmware_packages(&firmware),
        cubeide_version: ide_version,
        cubeide_root: ide_root.map(|p| p.display().to_string()),
        firmware_root: firmware.display().to_string(),
    }
}

/// 用默认根探测一次（**无缓存**：写盘闸每次都要重新确认，缓存会漏掉「中途换了环境」）。
pub fn detect() -> Environment {
    // Linux asset hosts keep the DB under a read-only CubeMX installation.
    // Probe that same installation for the CLI and MCP startup gate.
    #[cfg(target_os = "linux")]
    if let Ok(db) = std::env::var("IOCRS_DB_ROOT") {
        if let Some(home) = linux_cubemx_root(&db) {
            return detect_with(home, None, DEFAULT_CUBEIDE_ROOT);
        }
    }
    detect_with(DEFAULT_CUBEMX_ROOT, None, DEFAULT_CUBEIDE_ROOT)
}

#[cfg(target_os = "linux")]
fn linux_cubemx_root(db: &str) -> Option<&str> {
    let path = Path::new(db);
    if !path.is_absolute() || !path.ends_with("db") {
        return None;
    }
    path.parent()?.to_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_db_and_boot_share_installation() {
        assert_eq!(linux_cubemx_root("/srv/cube/db/"), Some("/srv/cube"));
        assert_eq!(linux_cubemx_root("relative/db"), None);
        assert_eq!(linux_cubemx_root("/srv/cube/notdb"), None);
    }

    fn setup(root: &Path) {
        let _ = fs::remove_dir_all(root);
        fs::create_dir_all(root.join("db")).unwrap();
        fs::write(
            root.join(".installationinformation"),
            b"\x00\x01SetupSTM32CubeMX-6.18.1\xff\xfe",
        )
        .unwrap();
        fs::write(
            root.join("db").join("package.xml"),
            br#"<Package><PackDescription Release="DB.6.0.181" Type="db"/></Package>"#,
        )
        .unwrap();
    }

    #[test]
    fn each_probe_matches_oracle_regex_semantics() {
        let root = std::env::temp_dir().join("iocrs_env_detect");
        setup(&root);
        assert_eq!(cubemx_version(&root).as_deref(), Some("6.18.1"));
        assert_eq!(db_version(&root).as_deref(), Some("DB.6.0.181"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn firmware_package_filter_and_sort() {
        let root = std::env::temp_dir().join("iocrs_env_fw");
        let _ = fs::remove_dir_all(&root);
        for name in [
            "STM32Cube_FW_G4_V1.6.3",
            "STM32Cube_FW_C0_V1.4.1",
            "STM32Cube_FW_H7_V1.13.0",
            "not_a_package",
            "STM32Cube_FW_G4_V", // 版本空 → 拒绝
        ] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        // A valid-looking package name still needs to resolve to a directory.
        fs::write(root.join("STM32Cube_FW_G4_V9.0.0"), b"not a directory").unwrap();
        let got = firmware_packages(&root);
        assert_eq!(
            got,
            vec![
                "STM32Cube_FW_C0_V1.4.1",
                "STM32Cube_FW_G4_V1.6.3",
                "STM32Cube_FW_H7_V1.13.0"
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cubeide_picks_highest_version() {
        let root = std::env::temp_dir().join("iocrs_env_ide");
        let _ = fs::remove_dir_all(&root);
        for v in ["2.2.0", "2.10.0", "2.9.1"] {
            fs::create_dir_all(root.join(format!("STM32CubeIDE_{v}")).join("STM32CubeIDE")).unwrap();
        }
        fs::write(root.join("STM32CubeIDE_99.0.0"), b"not a directory").unwrap();
        fs::create_dir(root.join("STM32CubeIDE_100.bad")).unwrap();
        let (version, path) = cubeide_version(&root);
        assert_eq!(version.as_deref(), Some("2.10.0"));
        assert_eq!(path, Some(root.join("STM32CubeIDE_2.10.0/STM32CubeIDE")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_install_yields_none_not_panic() {
        let root = std::env::temp_dir().join("iocrs_env_missing_xyz");
        let _ = fs::remove_dir_all(&root);
        assert_eq!(cubemx_version(&root), None);
        assert_eq!(db_version(&root), None);
        assert!(firmware_packages(&root).is_empty());
        let (v, p) = cubeide_version(&root);
        assert!(v.is_none() && p.is_none());
    }
}
