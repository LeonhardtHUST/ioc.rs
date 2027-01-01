//! 启动链（T-R3-07）：**`env_probe` → `receipt.selfcheck()` → 注册工具**。
//!
//! 三步**按固定顺序**执行并逐步记录（[`BootStep`]），任一步失败 ⇒
//! `services.write_tools_enabled = false`：写工具（plan/apply/generate/rollback）
//! 一律返回 `E_ENV_*`，**只读工具仍可用**。
//!
//! 补 Python 欠项：`receipt.selfcheck()` 在 Python 里从未被调用；本链第二步
//! **真的调用**它（`ioc-service::selfcheck::run`），并把结论纳入降级判据。

use crate::registry;
use ioc_env::EnvReport;
use ioc_service::{BootSelfcheck, Services};
use std::path::PathBuf;

/// 一步启动结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootStep {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// 启动结论。
#[derive(Debug, Clone)]
pub struct BootOutcome {
    pub services: Services,
    pub env_report: EnvReport,
    pub selfcheck: BootSelfcheck,
    pub steps: Vec<BootStep>,
}

impl BootOutcome {
    /// 三步全绿。
    pub fn ok(&self) -> bool {
        self.steps.iter().all(|step| step.ok)
    }

    /// 写工具是否可用（= 三步全绿）。
    pub fn write_tools_enabled(&self) -> bool {
        self.services.write_tools_enabled
    }

    pub fn failed_steps(&self) -> Vec<&BootStep> {
        self.steps.iter().filter(|step| !step.ok).collect()
    }

    /// 人类可读的一行启动摘要（`--verbose` / 日志用）。
    pub fn summary(&self) -> String {
        let steps: Vec<String> = self
            .steps
            .iter()
            .map(|step| {
                format!(
                    "{}:{}",
                    step.name,
                    if step.ok { "ok" } else { "FAIL" }
                )
            })
            .collect();
        format!(
            "boot [{}] write_tools={}",
            steps.join(" -> "),
            if self.write_tools_enabled() {
                "enabled"
            } else {
                "disabled"
            }
        )
    }
}

/// 启动配置。
///
/// `base` 是**预设**的 [`Services`]（装配好 `db` / `allowed_roots` / `receipt_store`），
/// boot 只在其上补 `manifest` / `environment` / `write_tools_enabled` ——
/// 这样 `ioc-mcp` 不必直接依赖 `ioc-db` / `ioc-txn`（守 ARCH §2.10 依赖清单）。
#[derive(Debug, Clone)]
pub struct BootConfig {
    pub base: Services,
    pub manifest_path: PathBuf,
    /// 可注入（默认 `ioc_env::detect()`），单测无需真实机器。
    pub environment: ioc_env::Environment,
}

impl BootConfig {
    /// 用默认探测（真实机器）构造。
    pub fn with_detect(allowed_roots: Vec<PathBuf>, manifest_path: PathBuf) -> BootConfig {
        BootConfig {
            base: Services::offline(allowed_roots),
            manifest_path,
            environment: ioc_env::detect(),
        }
    }
}

/// 执行启动链。
pub fn boot(config: BootConfig) -> BootOutcome {
    let mut steps: Vec<BootStep> = Vec::new();

    // Step 1: env_probe（读 manifest → 探测 → 比对）
    let (manifest, env_report) = match ioc_env::load_manifest(&config.manifest_path) {
        Ok(manifest) => {
            let report = ioc_env::probe_with(&manifest, config.environment.clone());
            let ok = report.is_clean();
            steps.push(BootStep {
                name: "env_probe",
                ok,
                detail: format!(
                    "db={:?} cubemx={:?} cubeide={:?} mismatches={}",
                    report.db,
                    report.cubemx,
                    report.cubeide,
                    report.mismatches.len()
                ),
            });
            (Some(manifest), report)
        }
        Err(error) => {
            steps.push(BootStep {
                name: "env_probe",
                ok: false,
                detail: format!("manifest load failed: {error}"),
            });
            (None, EnvReport::default())
        }
    };

    // Step 2: receipt.selfcheck()（Python 欠项：这里真的调用）
    let selfcheck = ioc_service::selfcheck::run(&config.base.receipt_store);
    steps.push(BootStep {
        name: "receipt_selfcheck",
        ok: selfcheck.ok(),
        detail: if selfcheck.ok() {
            format!("{} check(s) passed", selfcheck.receipt.items.len())
        } else {
            selfcheck.problems().join("; ")
        },
    });

    // Step 3: 注册工具（八工具全部声明；数量不符即失败）
    let tool_count = registry::tool_names().len();
    steps.push(BootStep {
        name: "register_tools",
        ok: tool_count == 8,
        detail: format!("{tool_count} tools registered"),
    });

    // 降级：任一步失败 ⇒ 写工具禁用，只读工具照常
    let write_tools_enabled = steps.iter().all(|step| step.ok);
    let mut services = config.base;
    services.manifest = manifest;
    services.environment = config.environment;
    services.write_tools_enabled = write_tools_enabled;

    BootOutcome {
        services,
        env_report,
        selfcheck,
        steps,
    }
}

/// 用真实机器探测跑一次 boot。
pub fn boot_default(allowed_roots: Vec<PathBuf>, manifest_path: PathBuf) -> BootOutcome {
    boot(BootConfig::with_detect(allowed_roots, manifest_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ioc_env::{Manifest, MANIFEST_SCHEMA};
    use serde_json::json;
    use std::fs;

    fn env() -> ioc_env::Environment {
        ioc_env::Environment {
            cubemx_root: "C:/ST/STM32CubeMX".to_string(),
            cubemx_version: Some("6.18.1".to_string()),
            db_version: Some("DB.6.0.181".to_string()),
            firmware_packages: vec!["STM32Cube_FW_G4_V1.6.3".to_string()],
            cubeide_version: Some("2.2.0".to_string()),
            cubeide_root: Some("C:/ST/STM32CubeIDE_2.2.0/STM32CubeIDE".to_string()),
            firmware_root: "C:/Fixture/STM32Cube/Repository".to_string(),
        }
    }

    fn write_manifest(dir: &std::path::Path, db_version: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join("env-manifest.json");
        let mut manifest = Manifest::from_environment(&env());
        manifest.db_version = db_version.to_string();
        let text = serde_json::to_string(&manifest.to_json()).unwrap();
        assert!(text.contains(MANIFEST_SCHEMA));
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn clean_boot_enables_write_tools_with_three_steps() {
        let root = std::env::temp_dir().join("iocrs_boot_ok");
        let _ = fs::remove_dir_all(&root);
        let manifest_path = write_manifest(&root, "DB.6.0.181");
        let outcome = boot(BootConfig {
            base: Services::offline(vec![root.clone()]),
            manifest_path,
            environment: env(),
        });
        assert!(outcome.ok(), "{}", outcome.summary());
        assert!(outcome.write_tools_enabled());
        let names: Vec<&str> = outcome.steps.iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["env_probe", "receipt_selfcheck", "register_tools"]);
        assert!(outcome.summary().contains("write_tools=enabled"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn db_drift_disables_write_tools_but_readonly_still_works() {
        let root = std::env::temp_dir().join("iocrs_boot_drift");
        let _ = fs::remove_dir_all(&root);
        // manifest 写 DB.6.0.180，实际环境是 DB.6.0.181 ⇒ env_probe 失败
        let manifest_path = write_manifest(&root, "DB.6.0.180");
        let outcome = boot(BootConfig {
            base: Services::offline(vec![root.clone()]),
            manifest_path,
            environment: env(),
        });
        assert!(!outcome.ok());
        assert!(!outcome.write_tools_enabled());
        assert_eq!(outcome.failed_steps().len(), 1);
        assert_eq!(outcome.failed_steps()[0].name, "env_probe");

        // 写工具被拒
        let json = outcome
            .services
            .dispatch(ioc_core::Tool::PlanChanges, json!({}))
            .to_json();
        assert_eq!(json["code"], json!("E_ENV_MISSING"));
        assert_eq!(json["launches"], json!(0));

        // 只读工具仍可用（env_probe 走真实实现，能读到漂移明细）
        let env_out = outcome
            .services
            .dispatch(ioc_core::Tool::EnvProbe, json!({}))
            .to_json();
        assert_eq!(env_out["ok"], json!(true));
        assert_eq!(env_out["launches"], json!(0));
        assert_eq!(env_out["data"]["mismatches"].as_array().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn apply_cubemx_version_drift_is_zero_write_with_clean_boot_control() {
        use ioc_core::{guard::guard_with_reason, sha256::sha256_hex, IocFile, Parser, Tool};
        use ioc_service::runner::{CubeMxRunner, RunError, RunOutcome, RunRequest};
        use std::collections::BTreeMap;
        use std::path::Path;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        // Include empty directories as well as file contents; never skip a failed read.
        fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
            fn walk(root: &Path, dir: &Path, entries: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let entry = entry.unwrap();
                    let path = entry.path();
                    let key = path.strip_prefix(root).unwrap().to_path_buf();
                    let kind = entry.file_type().unwrap();
                    if kind.is_dir() {
                        entries.insert(key, None);
                        walk(root, &path, entries);
                    } else {
                        assert!(kind.is_file(), "unexpected entry: {}", path.display());
                        entries.insert(key, Some(fs::read(&path).unwrap()));
                    }
                }
            }
            let mut entries = BTreeMap::new();
            walk(root, root, &mut entries);
            entries
        }

        // Observe the real runner port independently of the envelope's launch count.
        #[derive(Default)]
        struct RunnerSpy(AtomicUsize);
        impl CubeMxRunner for RunnerSpy {
            fn run_script(&self, _: &RunRequest<'_>) -> Result<RunOutcome, RunError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Err(RunError::Spawn("apply must not call the runner".to_string()))
            }
        }

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("iocrs-g6a-apply-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).expect("create private fixture (never reuse an existing path)");
        let fixture = Fixture(root);
        let project = fixture.0.join("project");
        fs::create_dir(&project).unwrap();
        let ioc = project.join("a.ioc");
        let mut file = IocFile::new();
        file.insert("Mcu.IPNb".into(), "0".into());
        file.insert("Mcu.Name".into(), "STM32G474VETx".into());
        file.insert("Mcu.PinsNb".into(), "0".into());
        let source = file.to_bytes();
        assert_eq!(
            IocFile::parse(&source, Parser::Strict).unwrap().to_bytes(),
            source
        );
        fs::write(&ioc, &source).unwrap();

        let runner = Arc::new(RunnerSpy::default());
        let mut base = Services::offline(vec![fixture.0.clone()]);
        base.runner = Some(runner.clone());
        let clean_config = BootConfig {
            base,
            manifest_path: write_manifest(&fixture.0, "DB.6.0.181"),
            environment: env(),
        };
        let guarded = guard_with_reason(&ioc, &clean_config.base.allowed_roots, false).unwrap();
        let path = guarded.to_string_lossy().replace('\\', "/");
        let sha = sha256_hex(&source);
        let changes = json!([{"kind": "pin", "pin": "PA9"}]);
        // ioc_txn::addr protocol: compact JSON with sorted keys, then SHA-256[..12].
        // Serialize just this binding in memory; plan_changes would write a plan record.
        let binding = json!({"changes": changes, "path": path, "source_sha256": sha});
        let digest = sha256_hex(&serde_json::to_vec(&binding).unwrap());
        let plan_id = &digest[..12];
        let args = json!({
            "ioc_path": ioc.to_str().unwrap(),
            "human_ack_id": "g6a-test-ack",
            "expected_sha256": sha,
            "plan": {
                "plan_id": plan_id,
                "ioc_path": path,
                "source_sha256": sha,
                "changes_echo": changes,
                "target_sha256": null,
                "expanded_steps": [],
                "notes": [],
                "predicted_changes": {"added": {}, "removed": {}, "changed": {}, "token_changed": {}},
            },
        });

        let before = snapshot(&fixture.0);
        let mut drift_config = clean_config.clone();
        drift_config.environment.cubemx_version = Some("6.19.0".to_string());
        let drift = boot(drift_config);
        let failed_steps: Vec<_> = drift.failed_steps().iter().map(|step| step.name).collect();
        assert_eq!(failed_steps, vec!["env_probe"]);
        let mismatches = &drift.env_report.mismatches;
        assert_eq!(mismatches.len(), 1, "{mismatches:?}");
        assert_eq!(
            mismatches[0].to_json(),
            json!({"field": "cubemx_version", "expected": "6.18.1", "actual": "6.19.0"})
        );
        let blocked = drift
            .services
            .dispatch(Tool::ApplyChanges, args.clone())
            .to_json();
        assert_eq!(blocked["code"], json!("E_ENV_MISSING"), "{blocked}");
        assert_eq!(blocked["ok"], json!(false), "{blocked}");
        assert_eq!(blocked["launches"], json!(0), "{blocked}");
        assert_eq!(runner.0.load(Ordering::Relaxed), 0);
        assert_eq!(snapshot(&fixture.0), before, "drift must not change the fixture tree");
        assert_eq!(fs::read(&ioc).unwrap(), source);

        let clean = boot(clean_config);
        assert!(clean.ok(), "{}", clean.summary());
        let applied = clean.services.dispatch(Tool::ApplyChanges, args).to_json();
        assert_eq!(applied["ok"], json!(true), "{applied}");
        assert_eq!(applied["code"], json!("OK_NOOP"), "{applied}");
        assert_eq!(applied["launches"], json!(0));
        assert_eq!(runner.0.load(Ordering::Relaxed), 0);
        assert_eq!(applied["details"]["plan_store"]["state"], json!("no_store"));
        assert_eq!(applied["details"]["backup_created"], json!(true));
        assert_eq!(applied["details"]["receipt_created"], json!(true));
        let backup = applied["details"]["backup_path"].as_str().unwrap();
        let receipt = applied["details"]["receipt_path"].as_str().unwrap();
        assert_eq!(fs::read(backup).unwrap(), source);
        let receipt: serde_json::Value = serde_json::from_slice(&fs::read(receipt).unwrap()).unwrap();
        assert_eq!(receipt["schema"], json!("iocrs-receipt-v1"));
        assert_eq!(receipt["tool"], json!("apply_changes"));
        assert_eq!(receipt["plan_id"], json!(plan_id));
        assert_eq!(receipt["applied_sha256"], json!(sha));
        assert_eq!(fs::read(&ioc).unwrap(), source);
    }

    #[test]
    fn missing_manifest_fails_first_step() {
        let root = std::env::temp_dir().join("iocrs_boot_nomanifest");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let outcome = boot(BootConfig {
            base: Services::offline(vec![root.clone()]),
            manifest_path: root.join("nope.json"),
            environment: env(),
        });
        assert!(!outcome.ok());
        assert_eq!(outcome.failed_steps()[0].name, "env_probe");
        assert!(!outcome.write_tools_enabled());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn broken_receipt_fails_selfcheck_step() {
        let root = std::env::temp_dir().join("iocrs_boot_badreceipt");
        let _ = fs::remove_dir_all(&root);
        let manifest_path = write_manifest(&root, "DB.6.0.181");
        let mut base = Services::offline(vec![root.clone()]);
        base.receipt_store
            .register(ioc_service::Receipt {
                receipt_sha256:
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_string(),
                cache_key: String::new(), // 故意坏：cache_key 空
                tool: "generate_project".to_string(),
            })
            .unwrap();
        let outcome = boot(BootConfig {
            base,
            manifest_path,
            environment: env(),
        });
        assert!(!outcome.ok());
        assert_eq!(outcome.failed_steps()[0].name, "receipt_selfcheck");
        assert!(!outcome.write_tools_enabled());
        let _ = fs::remove_dir_all(&root);
    }
}
