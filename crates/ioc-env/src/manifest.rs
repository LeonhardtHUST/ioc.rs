//! `manifest.json` 读取、`mismatches[]` 与 Q2 保留窗口判据（T-R3-06 / FR-P2-03）。
//!

use crate::detect::{DB_VERSION_TARGET, Environment};
use crate::EnvError;
use serde_json::{json, Value};
use std::path::Path;

/// 本项目 manifest 的 schema 标识。
pub const MANIFEST_SCHEMA: &str = "iocrs-env-manifest-v1";

/// 一条环境差异（字段 / 期望 / 实际）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub field: String,
    pub expected: String,
    pub actual: String,
}

impl Mismatch {
    pub fn to_json(&self) -> Value {
        json!({ "field": self.field, "expected": self.expected, "actual": self.actual })
    }
}

/// 环境基线清单。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// DB 版本（`DB.6.0.181`），Q2 判据锚点。
    pub db_version: String,
    pub cubemx_version: Option<String>,
    pub cubeide_version: Option<String>,
    pub firmware_packages: Vec<String>,
}

impl Manifest {
    /// 从一次探测结果构造（`rebuild_manifest` / 测试用）。
    pub fn from_environment(env: &Environment) -> Manifest {
        Manifest {
            db_version: env
                .db_version
                .clone()
                .unwrap_or_else(|| DB_VERSION_TARGET.to_string()),
            cubemx_version: env.cubemx_version.clone(),
            cubeide_version: env.cubeide_version.clone(),
            firmware_packages: env.firmware_packages.clone(),
        }
    }

    /// 序列化为 JSON（手写，保键序、无外部依赖假设）。
    pub fn to_json(&self) -> Value {
        json!({
            "schema": MANIFEST_SCHEMA,
            "db_version": self.db_version,
            "cubemx_version": self.cubemx_version,
            "cubeide_version": self.cubeide_version,
            "firmware_packages": self.firmware_packages,
        })
    }

    /// 从 JSON 解析。
    pub fn from_json(value: &Value) -> Result<Manifest, EnvError> {
        let schema = value
            .get("schema")
            .and_then(Value::as_str)
            .ok_or_else(|| EnvError::Manifest("missing schema".to_string()))?;
        if schema != MANIFEST_SCHEMA {
            return Err(EnvError::Manifest(format!(
                "unsupported manifest schema {schema:?}（期望 {MANIFEST_SCHEMA}）"
            )));
        }
        let db_version = value
            .get("db_version")
            .and_then(Value::as_str)
            .ok_or_else(|| EnvError::Manifest("missing db_version".to_string()))?
            .to_string();
        let opt = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let firmware_packages = value
            .get("firmware_packages")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Manifest {
            db_version,
            cubemx_version: opt("cubemx_version"),
            cubeide_version: opt("cubeide_version"),
            firmware_packages,
        })
    }
}

/// 读 manifest；`Err` 只用于「文件存在但不可解析」，文件不存在单独报。
pub fn load_manifest(path: &Path) -> Result<Manifest, EnvError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| EnvError::Manifest(format!("{}: {e}", path.display())))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| EnvError::Manifest(format!("{}: {e}", path.display())))?;
    Manifest::from_json(&value)
}

/// 写 manifest（原子替换：先写 `.tmp` 再 rename，避免半截文件）。
pub fn write_manifest(manifest: &Manifest, out: &Path) -> Result<(), EnvError> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| EnvError::Io(format!("{}: {e}", parent.display())))?;
    }
    let text = serde_json::to_string_pretty(&manifest.to_json())
        .map_err(|e| EnvError::Io(format!("serialize: {e}")))?;
    let tmp = out.with_extension("json.tmp");
    std::fs::write(&tmp, text.as_bytes())
        .map_err(|e| EnvError::Io(format!("{}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, out).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        EnvError::Io(format!("{}: {e}", out.display()))
    })
}

fn cmp_field(
    out: &mut Vec<Mismatch>,
    field: &str,
    expected: Option<&str>,
    actual: Option<&str>,
) {
    let want = expected.unwrap_or("");
    let got = actual.unwrap_or("");
    if want != got {
        out.push(Mismatch {
            field: field.to_string(),
            expected: want.to_string(),
            actual: got.to_string(),
        });
    }
}

/// 计算实际环境与 manifest 的差异（**无差异返回空数组**，字段不省略）。
///
/// 比对四项：`cubemx_version` / `db_version` / `cubeide_version` / `firmware_packages`
/// （固件包按排序后的集合比对；缺失/多余各记一条，`field = "firmware_packages"`）。
pub fn mismatches(env: &Environment, manifest: &Manifest) -> Vec<Mismatch> {
    let mut out: Vec<Mismatch> = Vec::new();
    cmp_field(
        &mut out,
        "cubemx_version",
        manifest.cubemx_version.as_deref(),
        env.cubemx_version.as_deref(),
    );
    cmp_field(
        &mut out,
        "db_version",
        Some(manifest.db_version.as_str()),
        env.db_version.as_deref(),
    );
    cmp_field(
        &mut out,
        "cubeide_version",
        manifest.cubeide_version.as_deref(),
        env.cubeide_version.as_deref(),
    );
    let expected_fw = &manifest.firmware_packages;
    let actual_fw = &env.firmware_packages;
    if expected_fw != actual_fw {
        let missing: Vec<&str> = expected_fw
            .iter()
            .filter(|p| !actual_fw.contains(p))
            .map(String::as_str)
            .collect();
        let extra: Vec<&str> = actual_fw
            .iter()
            .filter(|p| !expected_fw.contains(p))
            .map(String::as_str)
            .collect();
        out.push(Mismatch {
            field: "firmware_packages".to_string(),
            expected: format!("missing={missing:?}"),
            actual: format!("extra={extra:?}"),
        });
    }
    out
}

/// Q2 判据：manifest 的 DB 版本是否仍是目标支持窗口（`DB.6.0.181`）。
pub fn is_q2_window(manifest: &Manifest) -> bool {
    manifest.db_version == DB_VERSION_TARGET
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Environment;

    fn env() -> Environment {
        Environment {
            cubemx_root: "C:/ST/STM32CubeMX".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            db_version: Some("DB.6.0.181".to_string()),
            firmware_packages: vec![
                "STM32Cube_FW_G4_V1.6.3".to_string(),
                "STM32Cube_FW_H7_V1.13.0".to_string(),
            ],
            cubeide_version: Some("2.2.0".to_string()),
            cubeide_root: Some("C:/ST/STM32CubeIDE_2.2.0/STM32CubeIDE".to_string()),
            firmware_root: "C:/Fixture/STM32Cube/Repository".to_string(),
        }
    }

    #[test]
    fn identical_environment_has_empty_mismatches() {
        let e = env();
        let m = Manifest::from_environment(&e);
        assert!(mismatches(&e, &m).is_empty(), "无差异必须为空数组");
    }

    #[test]
    fn db_version_drift_is_detected() {
        let e = env();
        let mut m = Manifest::from_environment(&e);
        m.db_version = "DB.6.0.180".to_string();
        let got = mismatches(&e, &m);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].field, "db_version");
        assert_eq!(got[0].expected, "DB.6.0.180");
        assert_eq!(got[0].actual, "DB.6.0.181");
    }

    #[test]
    fn firmware_package_drift_reports_missing_and_extra() {
        let e = env();
        let mut m = Manifest::from_environment(&e);
        m.firmware_packages = vec!["STM32Cube_FW_G4_V1.6.3".to_string()];
        let got = mismatches(&e, &m);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].field, "firmware_packages");
        assert!(got[0].actual.contains("H7_V1.13.0"));
    }

    #[test]
    fn missing_value_vs_expected_is_a_mismatch() {
        let mut e = env();
        e.cubeide_version = None;
        let m = Manifest::from_environment(&env());
        let got = mismatches(&e, &m);
        assert!(got.iter().any(|x| x.field == "cubeide_version" && x.actual.is_empty()));
    }

    #[test]
    fn manifest_json_roundtrip_and_file_io() {
        let e = env();
        let m = Manifest::from_environment(&e);
        let value = m.to_json();
        assert_eq!(value["schema"], json!(MANIFEST_SCHEMA));
        assert_eq!(Manifest::from_json(&value).unwrap(), m);

        let root = std::env::temp_dir().join("iocrs_env_manifest_io");
        let _ = std::fs::remove_dir_all(&root);
        let path = root.join("env-manifest.json");
        write_manifest(&m, &path).unwrap();
        assert_eq!(load_manifest(&path).unwrap(), m);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn q2_window_is_pinned_to_db_6_0_181() {
        let e = env();
        assert!(is_q2_window(&Manifest::from_environment(&e)));
        let mut m = Manifest::from_environment(&e);
        m.db_version = "DB.6.0.182".to_string();
        assert!(!is_q2_window(&m));
    }
}
