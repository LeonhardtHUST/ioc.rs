//! `ioc-env` —— 环境探测、manifest 与版本闸（B3 / R3，FR-P0-09 / FR-P2-03 / G6）。
//!
//! - [`detect`]：`cubemx` / `db` / `cubeide` / `firmware_packages` 实际值（零 JVM、零写盘）；
//! - [`probe`]：与 [`Manifest`] 比对，产出 [`EnvReport`]（`mismatches[]` 无差异时为空数组）；
//! - [`gate`]：在 `CubeMxRunner::run_script` **之前**执行，漂移 ⇒ `Err(Code)`，
//!   `launches=0` 且零落盘（C6，判据是「没写」）；
//! - [`rebuild_manifest`]：`6.18.1 → 6.19` 重建入口（供 `xtask manifest-rebuild`）。
//!

pub mod detect;
pub mod drift;
pub mod gate;
pub mod manifest;

pub use detect::{
    cubemx_version, db_version, detect, detect_with, firmware_packages, Environment,
    DEFAULT_CUBEMX_ROOT, DEFAULT_CUBEIDE_ROOT, DB_VERSION_TARGET,
};
pub use drift::rebuild_manifest;
pub use gate::gate;
pub use manifest::{
    is_q2_window, load_manifest, mismatches, write_manifest, Manifest, Mismatch, MANIFEST_SCHEMA,
};

use serde_json::{json, Value};
use thiserror::Error;

/// 一次体检的结论（ARCH §2.7 签名）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvReport {
    pub cubemx: Option<String>,
    pub db: Option<String>,
    pub cubeide: Option<String>,
    pub firmware_packages: Vec<String>,
    /// 与 manifest 的差异；**无差异为空数组**（字段恒在，不省略）。
    pub mismatches: Vec<Mismatch>,
}

impl EnvReport {
    pub fn to_json(&self) -> Value {
        json!({
            "cubemx": self.cubemx,
            "db": self.db,
            "cubeide": self.cubeide,
            "firmware_packages": self.firmware_packages,
            // mismatches 恒在：空数组表示「无差异」
            "mismatches": self.mismatches.iter().map(Mismatch::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn is_clean(&self) -> bool {
        self.mismatches.is_empty()
    }
}

/// 用默认根探测并与 `manifest` 比对。
pub fn probe(manifest: &Manifest) -> EnvReport {
    probe_with(manifest, detect())
}

/// 用注入的环境探测并与 `manifest` 比对（单测用）。
pub fn probe_with(manifest: &Manifest, env: Environment) -> EnvReport {
    let diffs = mismatches(&env, manifest);
    EnvReport {
        cubemx: env.cubemx_version,
        db: env.db_version,
        cubeide: env.cubeide_version,
        firmware_packages: env.firmware_packages,
        mismatches: diffs,
    }
}

/// `ioc-env` 统一错误。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EnvError {
    #[error("io error: {0}")]
    Io(String),
    #[error("manifest error: {0}")]
    Manifest(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_reports_clean_when_manifest_matches() {
        let env = Environment {
            cubemx_root: "C:/ST/STM32CubeMX".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            db_version: Some("DB.6.0.181".to_string()),
            firmware_packages: vec!["STM32Cube_FW_G4_V1.6.3".to_string()],
            cubeide_version: Some("2.2.0".to_string()),
            cubeide_root: Some("C:/ST/STM32CubeIDE_2.2.0/STM32CubeIDE".to_string()),
            firmware_root: "C:/Fixture/STM32Cube/Repository".to_string(),
        };
        let manifest = Manifest::from_environment(&env);
        let report = probe_with(&manifest, env);
        assert!(report.is_clean());
        assert!(report.mismatches.is_empty());
        // to_json 里 mismatches 恒在（空数组）
        let json = report.to_json();
        assert_eq!(json["mismatches"], json!([]));
        assert_eq!(json["db"], json!("DB.6.0.181"));
    }

    #[test]
    fn probe_reports_drift_with_field_expected_actual() {
        let env = Environment {
            cubemx_version: Some("6.19.0".to_string()),
            db_version: Some("DB.6.0.182".to_string()),
            firmware_packages: Vec::new(),
            cubeide_version: None,
            ..Environment::default()
        };
        let manifest = Manifest {
            db_version: "DB.6.0.181".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            cubeide_version: Some("2.2.0".to_string()),
            firmware_packages: Vec::new(),
        };
        let report = probe_with(&manifest, env);
        assert!(!report.is_clean());
        let json = report.to_json();
        let items = json["mismatches"].as_array().unwrap();
        assert!(items.iter().any(|i| i["field"] == json!("db_version")
            && i["expected"] == json!("DB.6.0.181")
            && i["actual"] == json!("DB.6.0.182")));
        for item in items {
            assert!(item.get("field").is_some());
            assert!(item.get("expected").is_some());
            assert!(item.get("actual").is_some());
        }
    }
}
