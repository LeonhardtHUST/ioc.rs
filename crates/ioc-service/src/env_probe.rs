//! `env_probe`（T-R3-06）：只读环境体检，零 JVM、零写盘。
//!
//! 输出四类实际值（`cubemx` / `db` / `cubeide` / `firmware_packages`）与
//! `mismatches[]`（每条 `{field, expected, actual}`；**无差异时为空数组，字段不省略**）。
//! 有差异时产 `warn` issue（体检本身成功，写盘闸由 `ioc-env::gate` 在 B5 拒绝）。

use crate::{ServiceError, Services};
use ioc_core::{Code, Envelope, Issue, Severity, Tool};
use serde_json::{json, Value};

/// 执行 `env_probe`。
pub fn env_probe(svc: &Services) -> Result<Envelope, ServiceError> {
    let Some(manifest) = &svc.manifest else {
        return Err(ServiceError::EnvManifestMissing(
            "env_probe 需要 env-manifest.json，请显式提供 IOCRS_ENV_MANIFEST，当前未加载"
                .to_string(),
        ));
    };
    let report = ioc_env::probe_with(manifest, svc.environment.clone());

    let issues: Vec<Issue> = report
        .mismatches
        .iter()
        .map(|mismatch| {
            Issue::new(
                // 环境差异是 warn 级提示，不产生对外业务码
                None::<Code>,
                Severity::Warn,
                Some(format!("env_{}", mismatch.field)),
                format!(
                    "{} 期望 {:?}，实际 {:?}",
                    mismatch.field, mismatch.expected, mismatch.actual
                ),
            )
        })
        .collect();

    let mismatch_json: Vec<Value> = report.mismatches.iter().map(|m| m.to_json()).collect();

    Ok(
        Envelope::from_code_issues(Code::Ok, issues, Tool::EnvProbe)
            .with_message(format!(
                "env_probe: db={:?} cubemx={:?} cubeide={:?}，{} 项与 manifest 不符",
                report.db,
                report.cubemx,
                report.cubeide,
                report.mismatches.len()
            ))
            .with_launches(0)
            .with_data("cubemx", json!(report.cubemx))
            .with_data("db", json!(report.db))
            .with_data("cubeide", json!(report.cubeide))
            .with_data("firmware_packages", json!(report.firmware_packages))
            .with_data("mismatches", json!(mismatch_json))
            .with_detail("clean", json!(report.is_clean()))
            .with_detail("mismatch_count", json!(report.mismatches.len())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ioc_env::{Environment, Manifest};
    use std::path::PathBuf;

    fn env_ok() -> Environment {
        Environment {
            cubemx_root: "C:/ST/STM32CubeMX".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            db_version: Some("DB.6.0.181".to_string()),
            firmware_packages: vec!["STM32Cube_FW_G4_V1.6.3".to_string()],
            cubeide_version: Some("2.2.0".to_string()),
            cubeide_root: Some("C:/ST/STM32CubeIDE_2.2.0/STM32CubeIDE".to_string()),
            firmware_root: "C:/Fixture/STM32Cube/Repository".to_string(),
        }
    }

    fn svc_with(manifest: Manifest, env: Environment) -> Services {
        Services {
            apply_verified_write: false,
            db: ioc_db::DbIndex::default(),
            allowed_roots: vec![PathBuf::from(".")],
            manifest: Some(manifest),
            environment: env,
            write_tools_enabled: true,
            receipt_store: ioc_txn::ReceiptStore::new(),
            offline_scratch_root: None,
            offline_expected_db_release: None,
            runner: None,
            pio_core_dir: None,
        }
    }

    fn svc(env: Environment) -> Services {
        svc_with(Manifest::from_environment(&env), env)
    }

    #[test]
    fn clean_environment_has_empty_mismatches_array() {
        let env = env_ok();
        let envelope = env_probe(&svc(env)).unwrap();
        let json = envelope.to_json();
        assert_eq!(json["ok"], json!(true));
        assert_eq!(json["code"], json!("OK"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["tool"], json!("env_probe"));
        // 四类实际值都在 data 里
        assert_eq!(json["data"]["db"], json!("DB.6.0.181"));
        assert_eq!(json["data"]["cubemx"], json!("6.18.1"));
        assert_eq!(json["data"]["cubeide"], json!("2.2.0"));
        assert_eq!(
            json["data"]["firmware_packages"],
            json!(["STM32Cube_FW_G4_V1.6.3"])
        );
        // mismatches 恒在，空数组
        assert_eq!(json["data"]["mismatches"], json!([]));
        assert_eq!(json["details"]["clean"], json!(true));
        assert_eq!(json["judgement"], json!("pass"));
    }

    #[test]
    fn drift_produces_warn_issues_and_mismatch_entries() {
        let base = env_ok();
        // manifest 是基线（用未漂移的环境生成），env 是漂移后的实际值
        let manifest = Manifest::from_environment(&base);
        let mut env = base;
        env.db_version = Some("DB.6.0.182".to_string());
        let envelope = env_probe(&svc_with(manifest, env)).unwrap();
        let json = envelope.to_json();
        // 体检本身仍成功，但有 warn
        assert_eq!(json["ok"], json!(true));
        assert_eq!(json["judgement"], json!("pass_with_warnings"));
        assert_eq!(json["details"]["clean"], json!(false));
        let items = json["data"]["mismatches"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["field"], json!("db_version"));
        assert_eq!(items[0]["expected"], json!("DB.6.0.181"));
        assert_eq!(items[0]["actual"], json!("DB.6.0.182"));
        // warn issue 不带 code
        let issues = json["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0]["severity"], json!("warn"));
        assert_eq!(issues[0]["code"], Value::Null);
    }

    #[test]
    fn missing_manifest_is_explicit_env_missing() {
        let mut services = svc(env_ok());
        services.manifest = None;
        let err = env_probe(&services).unwrap_err();
        let json = err.to_envelope(Tool::EnvProbe).to_json();
        assert_eq!(json["code"], json!("E_ENV_MISSING"));
        assert_eq!(json["launches"], json!(0));
    }
}
