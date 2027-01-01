//! 版本闸（C6 / G6）：漂移 ⇒ 拒绝、`launches=0`、闸前零落盘。
//!
//! 判据是「**没写**」而不是「返回了码」：调用方（B5 的 `runner`）必须在
//! 启动 CubeMX 与任何落盘**之前**调用本函数，`Err` 时直接返回、不产生任何文件。

use crate::manifest::Manifest;
use crate::EnvReport;
use ioc_core::Code;

/// 环境准入。
///
/// - `db` 探测不到 ⇒ `E_ENV_MISSING`（环境不具备条件，需人工）；
/// - 与 manifest 有任何差异 ⇒ `E_ENV_VERSION_UNSUPPORTED`（版本漂移，需人工装回窗口）；
/// - 全部一致 ⇒ `Ok(())`。
///
/// `manifest` 是这道闸的**基线**：`report` 由 [`crate::probe`] 用同一份 manifest
/// 算出，二者必须成对传入，避免「用 A 的 manifest 探测、用 B 的 baseline 判定」。
pub fn gate(report: &EnvReport, manifest: &Manifest) -> Result<(), Code> {
    if report.db.is_none() {
        return Err(Code::EEnvMissing);
    }
    // DB 版本单独点明：Q2 判据的锚点，漂移时给最具体的信号
    if report.db.as_deref() != Some(manifest.db_version.as_str()) {
        return Err(Code::EEnvVersionUnsupported);
    }
    if !report.mismatches.is_empty() {
        return Err(Code::EEnvVersionUnsupported);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Mismatch;

    fn report(db: Option<&str>, mismatches: Vec<Mismatch>) -> EnvReport {
        EnvReport {
            cubemx: Some("6.18.1".to_string()),
            db: db.map(str::to_string),
            cubeide: Some("2.2.0".to_string()),
            firmware_packages: Vec::new(),
            mismatches,
        }
    }

    fn manifest() -> Manifest {
        Manifest {
            db_version: "DB.6.0.181".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            cubeide_version: Some("2.2.0".to_string()),
            firmware_packages: Vec::new(),
        }
    }

    #[test]
    fn clean_environment_passes() {
        assert_eq!(gate(&report(Some("DB.6.0.181"), vec![]), &manifest()), Ok(()));
    }

    #[test]
    fn missing_db_is_env_missing() {
        assert_eq!(gate(&report(None, vec![]), &manifest()), Err(Code::EEnvMissing));
    }

    #[test]
    fn db_drift_is_version_unsupported() {
        assert_eq!(
            gate(&report(Some("DB.6.0.180"), vec![]), &manifest()),
            Err(Code::EEnvVersionUnsupported)
        );
    }

    #[test]
    fn any_mismatch_blocks_even_if_db_matches() {
        let mm = vec![Mismatch {
            field: "cubeide_version".to_string(),
            expected: "2.2.0".to_string(),
            actual: "2.1.0".to_string(),
        }];
        assert_eq!(
            gate(&report(Some("DB.6.0.181"), mm), &manifest()),
            Err(Code::EEnvVersionUnsupported)
        );
    }
}
