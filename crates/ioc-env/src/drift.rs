//! manifest 重建入口（FR-P2-03 / `xtask manifest-rebuild`）。
//!

use crate::detect::{detect_with, DEFAULT_CUBEIDE_ROOT};
use crate::manifest::{write_manifest, Manifest};
use crate::EnvError;
use std::path::Path;

/// 从 CubeMX 安装根重建 manifest 并写入 `out`。
///
/// `cubemx_root` 应传 `C:\ST\STM32CubeMX`（其下有 `db/package.xml` 与
/// `.installationinformation`）。返回重建出的 [`Manifest`]。
pub fn rebuild_manifest(cubemx_root: &Path, out: &Path) -> Result<Manifest, EnvError> {
    if !cubemx_root.is_dir() {
        return Err(EnvError::Io(format!(
            "cubeMX root not found: {}",
            cubemx_root.display()
        )));
    }
    let env = detect_with(
        &cubemx_root.display().to_string(),
        None,
        DEFAULT_CUBEIDE_ROOT,
    );
    if env.db_version.is_none() {
        return Err(EnvError::Manifest(format!(
            "无法从 {}/db/package.xml 读出 DB 版本",
            cubemx_root.display()
        )));
    }
    let manifest = Manifest::from_environment(&env);
    write_manifest(&manifest, out)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rebuild_reads_db_release_and_writes_manifest() {
        let root = std::env::temp_dir().join("iocrs_env_rebuild");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("install").join("db")).unwrap();
        fs::write(
            root.join("install").join("db").join("package.xml"),
            br#"<Package><PackDescription Release="DB.6.0.181" Type="db"/></Package>"#,
        )
        .unwrap();
        fs::write(
            root.join("install").join(".installationinformation"),
            b"SetupSTM32CubeMX-6.18.1",
        )
        .unwrap();

        let out = root.join("fixtures").join("env-manifest.json");
        let manifest = rebuild_manifest(&root.join("install"), &out).unwrap();
        assert_eq!(manifest.db_version, "DB.6.0.181");
        assert_eq!(manifest.cubemx_version.as_deref(), Some("6.18.1"));
        assert!(out.is_file());
        // 回读一致
        assert_eq!(crate::load_manifest(&out).unwrap(), manifest);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_db_package_is_an_error() {
        let root = std::env::temp_dir().join("iocrs_env_rebuild_missing");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let err = rebuild_manifest(&root, &root.join("m.json")).unwrap_err();
        assert!(matches!(err, EnvError::Manifest(_) | EnvError::Io(_)));
        let _ = fs::remove_dir_all(&root);
    }
}
