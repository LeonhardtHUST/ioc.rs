//! `validate_ioc`（T-R3-05）：默认 `tier = static`（C1），走 `ioc-check` 20 条规则，不启 JVM。
//!
//! `tier = standard` 是本批（T-R5-06）接入的在线档：先过**环境闸**，再取工程锁，把
//! `.ioc` 复制到 `.iocmcp/in/` 后起 **一次** CubeMX 装载（`launches=1`），随后仍用静态
//! 规则集出结论。闸/锁/runner 缺失 ⇒ `launches=0` 且零落盘（C6 / G6）。
//!

use crate::{ServiceError, Services};
use ioc_core::{Code, Envelope, IocFile, Issue, Parser, Severity, Tool};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Instant;

/// C1 定案：默认 `static`。
pub const DEFAULT_TIER: &str = "static";
/// `tier` 闭集。
pub const TIERS: [&str; 2] = ["static", "standard"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateArgs {
    pub ioc_path: String,
    pub tier: String,
    pub no_ipdb: bool,
}

impl ValidateArgs {
    pub fn from_json(value: &Value) -> Result<ValidateArgs, ServiceError> {
        let obj = value
            .as_object()
            .ok_or_else(|| ServiceError::BadType("arguments 必须是对象".to_string()))?;
        let ioc_path = obj
            .get("ioc_path")
            .and_then(Value::as_str)
            .ok_or_else(|| ServiceError::BadType("ioc_path 必须是字符串".to_string()))?
            .to_string();
        let tier = obj
            .get("tier")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_TIER)
            .to_string();
        let no_ipdb = obj.get("no_ipdb").and_then(Value::as_bool).unwrap_or(false);
        Ok(ValidateArgs {
            ioc_path,
            tier,
            no_ipdb,
        })
    }
}

/// 执行 `validate_ioc`。
pub fn validate_ioc(svc: &Services, args: &ValidateArgs) -> Result<Envelope, ServiceError> {
    let started = Instant::now();
    let tier = match args.tier.as_str() {
        DEFAULT_TIER => ioc_check::Tier::Static,
        "standard" => ioc_check::Tier::Standard,
        other => {
            return Err(ServiceError::BadValue(format!(
                "tier 只允许 {TIERS:?}，收到 {other:?}"
            )))
        }
    };

    let path = ioc_core::guard::guard_with_reason(
        Path::new(&args.ioc_path),
        &svc.allowed_roots,
        false,
    )
    .map_err(ServiceError::PathForbidden)?;

    let bytes = std::fs::read(&path)
        .map_err(|e| ServiceError::Io(format!("{}: {e}", path.display())))?;
    let file = IocFile::parse(&bytes, Parser::Fast)
        .map_err(|e| ServiceError::Parse(e.to_string()))?;

    // standard：环境闸 → 工程锁 → 一次 CubeMX 装载（launches=1）；任何拒绝都返回
    // 已成型信封（launches 如实为 0 或 1），不启动第二次。
    let load_run = if tier == ioc_check::Tier::Standard {
        match crate::runner::load_only_run(svc, "validate_ioc", &path, &bytes) {
            Ok(run) => Some(run),
            Err(failure) => return Ok(failure.into_envelope(Tool::ValidateIoc)),
        }
    } else {
        None
    };

    // 20 条规则（同一规则集；standard 只是多做一次 CubeMX 装载，不改静态判定）
    let report = ioc_check::validate(&file, &svc.db, tier, args.no_ipdb);

    let mut issues: Vec<Issue> = report
        .issues
        .iter()
        .map(|issue| {
            let code = issue.code.and_then(ioc_core::contract::code);
            Issue::new(
                code,
                issue.severity,
                Some(issue.rule.to_string()),
                issue.message.clone(),
            )
        })
        .collect();
    if load_run.is_some() {
        issues.push(Issue::new(
            None::<Code>,
            Severity::Warn,
            None::<String>,
            "tier=standard 的 L2（值域真值）/L4（rt1↔rt2 收敛）未接入：本次只做了环境闸 + \
             一次 CubeMX 装载；结论仅由静态规则集给出，不代表值域/收敛已被证明"
                .to_string(),
        ));
    }

    // 顶层码：第一条 error 的业务码；无 error 则 OK
    let top_code = report
        .issues
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .find_map(|i| i.code.and_then(ioc_core::contract::code))
        .unwrap_or(Code::Ok);

    let launches = load_run.as_ref().map(|run| run.launches).unwrap_or(0);
    let tier_label = if load_run.is_some() { "standard" } else { DEFAULT_TIER };
    let layer_state = |state: &str, name: &str| json!({"name": name, "state": state});
    let mut envelope = Envelope::from_code_issues(top_code, issues, Tool::ValidateIoc)
        .with_message(if let Some(run) = &load_run {
            format!(
                "validate_ioc(tier=standard) 完成：{} error / {} warn / {} info；                 launches={}（一次 CubeMX 装载，exit_code={:?}）；L2/L4 未接入（见 notes）",
                report.error_count(),
                report.warn_count(),
                report.info_count(),
                run.launches,
                run.run.exit_code
            )
        } else {
            format!(
                "validate_ioc(tier=static) 完成：{} error / {} warn / {} info（未启动 CubeMX）",
                report.error_count(),
                report.warn_count(),
                report.info_count()
            )
        })
        .with_elapsed_s(started.elapsed().as_secs_f64())
        .with_launches(launches)
        .with_detail("tier", json!(tier_label))
        .with_detail("no_ipdb", json!(args.no_ipdb))
        .with_detail("error_count", json!(report.error_count()))
        .with_detail("warn_count", json!(report.warn_count()))
        .with_detail("info_count", json!(report.info_count()))
        .with_detail("launches", json!(launches))
        .with_detail("ioc_path", json!(path.to_string_lossy().replace('\\', "/")));
    if let Some(run) = &load_run {
        envelope = envelope
            .with_detail("standard_partial", json!(true))
            .with_detail("l2_l4", json!("NOT RUN"))
            .with_detail("launch", json!({
                "exit_code": run.run.exit_code,
                "elapsed_s": run.run.elapsed.as_secs_f64(),
                "input_copy": crate::project_store::posix(&run.input_copy),
                "script": crate::project_store::posix(&run.script_path),
                "lock_path": crate::project_store::posix(&run.lock_path),
                "lock_release": run.release_note,
                "cubemx_version": run.cubemx_version,
                "output_tail": crate::runner::output_tail(&run.run.output, 2000),
            }))
            .with_data("tier", json!("standard"))
            .with_data("launches", json!(run.launches))
            .with_data(
                "layers",
                json!([
                    layer_state("pass", "L0"),
                    layer_state("pass", "L1"),
                    layer_state("pass", "L3"),
                    layer_state("skipped", "L3'"),
                    layer_state("skipped", "L2"),
                    layer_state("skipped", "L4"),
                ]),
            )
            .with_data(
                "layers_not_run",
                json!(["L3'", "L2", "L4"]),
            )
            .with_data(
                "launch",
                json!({
                    "output_tail": crate::runner::output_tail(&run.run.output, 2000),
                    "exit_code": run.run.exit_code,
                    "elapsed_s": run.run.elapsed.as_secs_f64(),
                }),
            )
            .with_artifacts(vec![run.input_copy.clone()])
            .with_note(
                "S6：CubeMX 装载的是 .iocmcp/in/ 下的副本，源 .ioc 只读；L2/L4 真值层未接入",
            )
            .with_note(
                "receipt=null：本批不产出 validate 凭证，也不存在 validate→generate 的复用链",
            );
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_ioc(dir: &Path, body: &str) -> std::path::PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join("a.ioc");
        fs::write(&path, body).unwrap();
        path
    }

    fn legal_body() -> String {
        let mut s = String::from("#head\r\n");
        s.push_str("Mcu.Name=STM32G474VETx\r\nMcu.IPNb=2\r\nMcu.IP0=ADC1\r\nMcu.IP1=TIM6\r\n");
        s.push_str("ADC1.IPParameters=NbrOfConversion,ExternalTrigConv,Channel-0#ChannelRegularConversion,Rank-0#ChannelRegularConversion\r\n");
        s.push_str("ADC1.NbrOfConversion=1\r\nADC1.ExternalTrigConv=ADC_EXTERNALTRIG_T6_TRGO\r\n");
        s.push_str("ADC1.Channel-0#ChannelRegularConversion=ADC_CHANNEL_1\r\n");
        s.push_str("ADC1.Rank-0#ChannelRegularConversion=1\r\n");
        s.push_str("TIM6.IPParameters=TIM_MasterOutputTrigger\r\n");
        s.push_str("TIM6.TIM_MasterOutputTrigger=TIM_TRGO_UPDATE\r\n");
        s.push_str("ProjectManager.functionlistsort=1-Main-RCC-false-HAL-false,2-MX_TIM6_Init-TIM6-false-HAL-false\r\n");
        s
    }

    fn dangling_body() -> String {
        let mut s = String::from("#head\r\n");
        s.push_str("Mcu.Name=STM32G474VETx\r\nMcu.IPNb=1\r\nMcu.IP0=ADC1\r\n");
        s.push_str("ADC1.ExternalTrigConv=ADC_EXTERNALTRIG_T1_TRGO\r\n");
        s
    }

    #[test]
    fn default_tier_is_static_and_legal_file_has_zero_error() {
        let root = std::env::temp_dir().join("iocrs_validate_ok");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let args = ValidateArgs::from_json(&json!({ "ioc_path": path.to_string_lossy() })).unwrap();
        assert_eq!(args.tier, "static");
        let env = validate_ioc(&Services::offline(vec![root.clone()]), &args).unwrap();
        let json = env.to_json();
        assert_eq!(json["ok"], json!(true));
        assert_eq!(json["code"], json!("OK"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(json["details"]["tier"], json!("static"));
        assert_eq!(json["details"]["error_count"], json!(0));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dangling_trigger_blocks_with_business_code() {
        let root = std::env::temp_dir().join("iocrs_validate_dangling");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &dangling_body());
        let args = ValidateArgs::from_json(&json!({ "ioc_path": path.to_string_lossy() })).unwrap();
        let env = validate_ioc(&Services::offline(vec![root.clone()]), &args).unwrap();
        let json = env.to_json();
        assert_eq!(json["ok"], json!(false));
        assert_eq!(json["code"], json!("E_SEM_CROSS_REF_DANGLING"));
        assert_eq!(json["exit_code"], Value::Null); // 信封不含 exit_code 键（由 MCP 层转）
        assert!(json["details"]["error_count"].as_u64().unwrap() >= 1);
        // issue 带 rule + code
        let issues = json["issues"].as_array().unwrap();
        assert!(issues
            .iter()
            .any(|i| i["rule"] == json!("dangling_trigger")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn warn_info_issues_carry_no_code() {
        let root = std::env::temp_dir().join("iocrs_validate_warn");
        let _ = fs::remove_dir_all(&root);
        // pin_not_indexed 是 warn，不带 code
        let mut body = String::from("#head\r\nMcu.IPNb=0\r\nMcu.PinsNb=0\r\n");
        body.push_str("PD2.Signal=GPIO_Output\r\n");
        let path = write_ioc(&root, &body);
        let args = ValidateArgs::from_json(&json!({ "ioc_path": path.to_string_lossy() })).unwrap();
        let env = validate_ioc(&Services::offline(vec![root.clone()]), &args).unwrap();
        let json = env.to_json();
        for issue in json["issues"].as_array().unwrap() {
            if issue["severity"] == json!("warn") || issue["severity"] == json!("info") {
                assert_eq!(issue["code"], Value::Null, "{issue:?}");
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    fn standard_services(
        root: &std::path::Path,
        fake: &std::sync::Arc<crate::runner::test_support::FakeRunner>,
    ) -> Services {
        let env = ioc_env::Environment {
            cubemx_root: "C:/ST/STM32CubeMX".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            db_version: Some("DB.6.0.181".to_string()),
            firmware_packages: Vec::new(),
            cubeide_version: Some("2.2.0".to_string()),
            cubeide_root: Some("C:/ST/STM32CubeIDE_2.2.0".to_string()),
            firmware_root: "C:/Fixture/STM32Cube/Repository".to_string(),
        };
        let mut services = Services::offline(vec![root.to_path_buf()]);
        services.manifest = Some(ioc_env::Manifest::from_environment(&env));
        services.environment = env;
        services.runner = Some(fake.clone() as std::sync::Arc<dyn crate::runner::CubeMxRunner>);
        services
    }

    #[test]
    fn standard_without_a_runner_fails_closed_with_zero_launches() {
        let root = std::env::temp_dir().join("iocrs_validate_std");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let args = ValidateArgs {
            ioc_path: path.to_string_lossy().to_string(),
            tier: "standard".to_string(),
            no_ipdb: false,
        };
        let before = crate::r5_test_support::snapshot(&root);
        let env = validate_ioc(&Services::offline(vec![root.clone()]), &args)
            .expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["code"], json!("E_ENV_MISSING"), "{json}");
        assert_eq!(json["details"]["reason"], json!("manifest_missing"));
        assert_eq!(json["launches"], json!(0));
        assert!(!root.join(".iocmcp").exists());
        assert_eq!(crate::r5_test_support::snapshot(&root), before);

        let fake = crate::runner::test_support::FakeRunner::new();
        let mut services = standard_services(&root, &fake);
        services.runner = None;
        let env = validate_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["details"]["reason"], json!("cubemx_runner_missing"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn standard_gate_drift_is_zero_write_and_zero_launches() {
        let root = std::env::temp_dir().join("iocrs_validate_std_drift");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let fake = crate::runner::test_support::FakeRunner::new();
        let mut services = standard_services(&root, &fake);
        services.environment.db_version = Some("DB.6.0.182".to_string());
        let before = crate::r5_test_support::snapshot(&root);
        let args = ValidateArgs {
            ioc_path: path.to_string_lossy().to_string(),
            tier: "standard".to_string(),
            no_ipdb: false,
        };
        let env = validate_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["code"], json!("E_ENV_VERSION_UNSUPPORTED"), "{json}");
        assert_eq!(json["details"]["reason"], json!("cubemx_env_drift"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        assert!(!root.join(".iocmcp").exists());
        assert_eq!(crate::r5_test_support::snapshot(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    /// 启动自检闸：standard 会写 `.iocmcp/in` 并启动 CubeMX，必须与写工具同一道闸。
    #[test]
    fn standard_is_behind_the_boot_write_gate_and_zero_write() {
        let root = std::env::temp_dir().join("iocrs_validate_std_gate");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let fake = crate::runner::test_support::FakeRunner::new();
        let mut services = standard_services(&root, &fake);
        services.write_tools_enabled = false;
        let before = crate::r5_test_support::snapshot(&root);
        let args = ValidateArgs {
            ioc_path: path.to_string_lossy().to_string(),
            tier: "standard".to_string(),
            no_ipdb: false,
        };
        let env = validate_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json.as_object().unwrap().len(), 16, "{json}");
        assert_eq!(json["code"], json!("E_ENV_MISSING"), "{json}");
        assert_eq!(json["details"]["reason"], json!("write_gate_blocked"));
        assert_eq!(json["details"]["stage"], json!("write_gate"));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        assert!(!root.join(".iocmcp").exists(), "gate failure must be zero-write");
        assert_eq!(crate::r5_test_support::snapshot(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn standard_busy_lock_is_sideeffect_busy_and_zero_launch() {
        let root = std::env::temp_dir().join("iocrs_validate_std_busy");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let lock_dir = root.join(".iocmcp");
        std::fs::create_dir_all(&lock_dir).unwrap();
        std::fs::write(lock_dir.join("cubemx.lock"), b"{}").unwrap();
        let fake = crate::runner::test_support::FakeRunner::new();
        let services = standard_services(&root, &fake);
        let before = crate::r5_test_support::snapshot(&root);
        let args = ValidateArgs {
            ioc_path: path.to_string_lossy().to_string(),
            tier: "standard".to_string(),
            no_ipdb: false,
        };
        let env = validate_ioc(&services, &args).expect("finished failure envelope");
        let json = env.to_json();
        assert_eq!(json["code"], json!("E_IO_SIDEEFFECT_BUSY"), "{json}");
        assert_eq!(json["details"]["reason"], json!("cubemx_busy"));
        assert_eq!(json["retryable"], json!(true));
        assert_eq!(json["launches"], json!(0));
        assert_eq!(fake.calls(), 0);
        assert_eq!(crate::r5_test_support::snapshot(&root), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn standard_holds_the_project_lock_across_the_run() {
        let root = std::env::temp_dir().join("iocrs_validate_std_hold");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let fake = crate::runner::test_support::FakeRunner::new();
        // The fake re-acquires the lock from inside `run_script`: success means the
        // service released it too early.
        fake.probe_lock(root.clone());
        let services = standard_services(&root, &fake);
        let args = ValidateArgs {
            ioc_path: path.to_string_lossy().to_string(),
            tier: "standard".to_string(),
            no_ipdb: false,
        };
        let env = validate_ioc(&services, &args).expect("standard validate");
        let json = env.to_json();
        assert_eq!(json["code"], json!("OK"), "{json}");
        assert_eq!(fake.calls(), 1);
        assert!(
            fake.lock_held(),
            "the project lock must still be held while CubeMX runs"
        );
        // Release happens after the run: the lock file is gone by the time the
        // envelope is built, and the outcome is recorded there.
        assert!(!root.join(".iocmcp").join("cubemx.lock").exists());
        assert_eq!(json["details"]["launch"]["lock_release"], json!("Removed"));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn standard_runs_cube_load_once_and_reports_skipped_truth_layers() {
        let root = std::env::temp_dir().join("iocrs_validate_std_ok");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let fake = crate::runner::test_support::FakeRunner::new();
        let services = standard_services(&root, &fake);
        let args = ValidateArgs {
            ioc_path: path.to_string_lossy().to_string(),
            tier: "standard".to_string(),
            no_ipdb: false,
        };
        let env = validate_ioc(&services, &args).expect("standard validate");
        let json = env.to_json();
        assert_eq!(json.as_object().unwrap().len(), 16, "{json}");
        assert_eq!(json["ok"], json!(true), "{json}");
        assert_eq!(json["code"], json!("OK"));
        assert_eq!(json["launches"], json!(1));
        assert_eq!(fake.calls(), 1);
        assert_eq!(json["details"]["tier"], json!("standard"));
        assert_eq!(json["details"]["standard_partial"], json!(true));
        assert_eq!(json["details"]["l2_l4"], json!("NOT RUN"));
        assert_eq!(json["data"]["tier"], json!("standard"));
        let layers = json["data"]["layers"].as_array().unwrap();
        let states: Vec<(&str, &str)> = layers
            .iter()
            .map(|layer| {
                (
                    layer["name"].as_str().unwrap(),
                    layer["state"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            states,
            vec![
                ("L0", "pass"),
                ("L1", "pass"),
                ("L3", "pass"),
                ("L3'", "skipped"),
                ("L2", "skipped"),
                ("L4", "skipped"),
            ]
        );
        assert_eq!(
            json["data"]["layers_not_run"],
            json!(["L3'", "L2", "L4"])
        );
        // The disclosure is observable as a warn issue.
        assert!(
            json["issues"].as_array().unwrap().iter().any(|issue| {
                issue["severity"] == json!("warn")
                    && issue["message"]
                        .as_str()
                        .unwrap()
                        .contains("L2（值域真值）/L4")
            }),
            "{json}"
        );
        assert_eq!(json["artifacts"]["files"].as_array().unwrap().len(), 1);
        assert_eq!(json["receipt"], json!(null));
        let notes: Vec<&str> = json["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|note| note.as_str().unwrap())
            .collect();
        assert!(
            notes.iter().any(|note| note.contains("receipt=null")),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unknown_tier_is_bad_value() {
        let args = ValidateArgs {
            ioc_path: "x.ioc".to_string(),
            tier: "strict".to_string(),
            no_ipdb: false,
        };
        let err =
            validate_ioc(&Services::offline(vec![std::path::PathBuf::from(".")]), &args)
                .unwrap_err();
        assert_eq!(err.code(), Code::EArgBadValue);
    }

    #[test]
    fn validate_static_is_under_100ms() {
        let root = std::env::temp_dir().join("iocrs_validate_perf");
        let _ = fs::remove_dir_all(&root);
        let path = write_ioc(&root, &legal_body());
        let args = ValidateArgs::from_json(&json!({ "ioc_path": path.to_string_lossy() })).unwrap();
        let svc = Services::offline(vec![root.clone()]);
        let started = Instant::now();
        let env = validate_ioc(&svc, &args).unwrap();
        let elapsed = started.elapsed();
        eprintln!("validate_ioc(static) elapsed = {:?}", elapsed);
        assert!(env.ok());
        assert_eq!(env.to_json()["launches"], json!(0), "static is zero-JVM");
        assert_eq!(env.to_json()["details"]["tier"], json!("static"));
        assert!(elapsed.as_millis() < 100, "took {elapsed:?}");
        let _ = fs::remove_dir_all(&root);
    }
}
