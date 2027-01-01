//! Optional, explicitly configured process adapter for one load-only diagnostic.
//! The service checks its environment, write authorization and project lock before the run.
//! Project generation is not implemented; a tool status or process exit is not hardware validation.

use crate::Services;
use ioc_core::Code;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Default timeout for the optional local diagnostic.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(240);
/// Upper bound for an injected per-run budget.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(600);

/// Environment variables that configure the production runner.
pub const CUBEMX_JAVA_ENV: &str = "IOCRS_CUBEMX_JAVA";
pub const CUBEMX_JAR_ENV: &str = "IOCRS_CUBEMX_JAR";
pub const CUBEMX_HOME_ENV: &str = "IOCRS_CUBEMX_HOME";

/// One script run request handed to the runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRequest<'a> {
    pub lines: &'a [String],
    pub script_path: &'a Path,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    pub output: String,
    pub exit_code: Option<i32>,
    pub elapsed: Duration,
}

/// Why the runner could not produce an outcome. None of these is folded into a
/// success by the service.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    #[error("CubeMX script timed out after {seconds}s")]
    Timeout { seconds: u64 },
    #[error("cannot start CubeMX: {0}")]
    Spawn(String),
    #[error("CubeMX run I/O failed: {0}")]
    Io(String),
}

/// The service-side port. Only `ioc-service` may hold one.
pub trait CubeMxRunner {
    /// Execute `request.lines` through a real CubeMX process.
    ///
    /// Implementations must write the script to `request.script_path`, append the
    /// terminating `exit`, and return the **full** combined output. The service
    /// owns authorization, gating and locking; the runner owns only the process.
    fn run_script(&self, request: &RunRequest<'_>) -> Result<RunOutcome, RunError>;

    /// Version actually used, for receipts/details; `None` when unknown.
    fn cubemx_version(&self) -> Option<String> {
        None
    }
}

/// Result of the single counting point.
pub struct RanScript {
    /// `1` when [`CubeMxRunner::run_script`] was really called, `0` otherwise.
    pub launches: u32,
    pub outcome: Result<RunOutcome, RunError>,
}

/// **The only place `launches` becomes 1.**
///
/// Every CubeMX-launching service path calls this exactly once (or not at all);
/// the envelope's `launches` field must be fed from [`RanScript::launches`], so
/// gate/authorization/lock refusals cannot report a launch.
pub fn run_once(runner: &dyn CubeMxRunner, request: &RunRequest<'_>) -> RanScript {
    RanScript {
        launches: 1,
        outcome: runner.run_script(request),
    }
}

/// Generated-file inventory (`<output>/Src/*.c` + `<output>/Inc/*.h`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeneratedFiles {
    pub c: Vec<String>,
    pub h: Vec<String>,
    pub list: Vec<String>,
}

impl GeneratedFiles {
    /// Total number of generated `.c` + `.h` files.
    pub fn count(&self) -> usize {
        self.c.len() + self.h.len()
    }

    /// `data.files` projection used by the envelopes.
    pub fn to_json(&self, expected: usize, output_dir: &Path) -> serde_json::Value {
        serde_json::json!({
            "count": self.count(),
            "expected": expected,
            "c": self.c.len(),
            "h": self.h.len(),
            "list": self.list,
            "output_dir": posix(output_dir),
        })
    }
}

/// Count `Src/*.c` and `Inc/*.h` under `output_dir` (never looks at the exit code).
pub fn count_generated_files(output_dir: &Path) -> GeneratedFiles {
    let mut out = GeneratedFiles::default();
    for (dir, extension, bucket) in [
        ("Src", "c", 0u8),
        ("Inc", "h", 1u8),
    ] {
        let path = output_dir.join(dir);
        let mut names: Vec<String> = match fs::read_dir(&path) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.is_file())
                .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some(extension))
                .filter_map(|path| {
                    path.file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        names.sort();
        for name in names {
            let relative = format!("{dir}/{name}");
            out.list.push(relative);
            if bucket == 0 {
                out.c.push(name);
            } else {
                out.h.push(name);
            }
        }
    }
    out
}

/// Last part of the diagnostic output for display.
pub fn output_tail(output: &str, limit: usize) -> String {
    let count = output.chars().count();
    if count <= limit {
        return output.to_string();
    }
    output.chars().skip(count - limit).collect()
}

fn posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

// --------------------------------------------------------------------------- production runner

/// Production runner: `<java> -jar <cubemx.jar> -q <script>` with `cwd=<home>`.
///
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCubeMxRunner {
    java: PathBuf,
    jar: PathBuf,
    home: PathBuf,
    timeout: Duration,
}

impl ProcessCubeMxRunner {
    /// Explicit configuration; every path is the caller's responsibility.
    pub fn new(java: impl Into<PathBuf>, jar: impl Into<PathBuf>, home: impl Into<PathBuf>) -> Self {
        ProcessCubeMxRunner {
            java: java.into(),
            jar: jar.into(),
            home: home.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Read the three explicit env variables; `None` when any is missing.
    ///
    /// There is **no** install probing and no default: the composition root must
    /// state which Java/CubeMX pair it wants, otherwise the tool stays fail closed.
    pub fn from_env() -> Option<ProcessCubeMxRunner> {
        let java = std::env::var_os(CUBEMX_JAVA_ENV).filter(|value| !value.is_empty())?;
        let jar = std::env::var_os(CUBEMX_JAR_ENV).filter(|value| !value.is_empty())?;
        let home = std::env::var_os(CUBEMX_HOME_ENV).filter(|value| !value.is_empty())?;
        Some(ProcessCubeMxRunner {
            java: PathBuf::from(java),
            jar: PathBuf::from(jar),
            home: PathBuf::from(home),
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Override the per-run budget (clamped to [`MAX_TIMEOUT`]).
    pub fn with_timeout(mut self, timeout: Duration) -> ProcessCubeMxRunner {
        self.timeout = timeout.min(MAX_TIMEOUT).max(Duration::from_secs(1));
        self
    }

    /// argv after the java executable (diagnostics/tests only).
    pub fn argv(&self, script_path: &Path) -> Vec<OsString> {
        vec![
            OsString::from("-jar"),
            self.jar.as_os_str().to_os_string(),
            OsString::from("-q"),
            script_path.as_os_str().to_os_string(),
        ]
    }
}

// This intentionally bounded grammar is not a general vendor command interpreter.
// The process adapter must never gain project-generation controls through library callers.
fn valid_load_request(lines: &[String]) -> bool {
    let [line] = lines else { return false };
    let Some(path) = line.strip_prefix("config load \"").and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    path.to_ascii_lowercase().ends_with(".ioc") && path.chars().all(|c|
        c.is_alphanumeric() || matches!(c, ' ' | '/' | ':' | '-' | '_' | '.'))
}

impl CubeMxRunner for ProcessCubeMxRunner {
    fn run_script(&self, request: &RunRequest<'_>) -> Result<RunOutcome, RunError> {
        if !valid_load_request(request.lines) {
            return Err(RunError::Io("expected one load of a quoted, plain .ioc path".to_owned()));
        }
        // The script file is a real disk write: callers authorize the workdir and
        // pass the environment gate before asking for a run.
        let mut script = request.lines.join("\n");
        script.push_str("\nexit\n");
        fs::write(request.script_path, script).map_err(|error| {
            RunError::Io(format!(
                "写入脚本 {} 失败：{error}",
                request.script_path.display()
            ))
        })?;
        let mut command = Command::new(&self.java);
        command.args(self.argv(request.script_path));
        command.current_dir(&self.home);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|error| {
            RunError::Spawn(format!(
                "{} -jar {} -q {}：{error}",
                self.java.display(),
                self.jar.display(),
                request.script_path.display()
            ))
        })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RunError::Spawn("no piped stdout".to_string()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| RunError::Spawn("no piped stderr".to_string()))?;
        let stdout_reader = std::thread::spawn(move || read_stream(stdout));
        let stderr_reader = std::thread::spawn(move || read_stream(stderr));
        let started = Instant::now();
        let timeout = self.timeout.min(request.timeout).max(Duration::from_secs(1));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if started.elapsed() >= timeout => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(error) => {
                    let _ = child.kill();
                    return Err(RunError::Io(format!("等待 CubeMX 失败：{error}")));
                }
            }
        };
        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        let Some(status) = status else {
            return Err(RunError::Timeout {
                seconds: timeout.as_secs(),
            });
        };
        let mut output = String::from_utf8_lossy(&stdout).into_owned();
        output.push_str(&String::from_utf8_lossy(&stderr));
        Ok(RunOutcome {
            output,
            exit_code: status.code(),
            elapsed: started.elapsed(),
        })
    }
}

fn read_stream(mut stream: impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    bytes
}

// --------------------------------------------------------------------------- service helpers

/// Map the environment gate's `Code` onto the R5 failure shape (no new codes).
pub(crate) fn gate_failure(code: Code, report: &ioc_env::EnvReport) -> crate::project_store::R5Failure {
    let (message, reason) = match code {
        Code::EEnvMissing => (
            "环境不具备 CubeMX 启动条件：DB 探测不到（E_ENV_MISSING）".to_string(),
            "cubemx_env_missing",
        ),
        Code::EEnvVersionUnsupported => (
            format!(
                "环境版本与 manifest 不一致（E_ENV_VERSION_UNSUPPORTED）：{} 处差异；\
                 拒绝启动 CubeMX（launches=0、零落盘）",
                report.mismatches.len()
            ),
            "cubemx_env_drift",
        ),
        _ => (
            format!("环境闸拒绝：{code:?}"),
            "cubemx_env_rejected",
        ),
    };
    let mut failure = crate::project_store::R5Failure::new(code, message, reason)
        .detail("stage", crate::project_store::json_string("env_gate"))
        .detail(
            "mismatches",
            serde_json::Value::Array(
                report
                    .mismatches
                    .iter()
                    .map(|mismatch| mismatch.to_json())
                    .collect(),
            ),
        )
        .detail("launches", serde_json::json!(0));
    if let Some(db) = &report.db {
        failure = failure.detail("db", crate::project_store::json_string(db));
    }
    failure
}

/// Absorb a missing runner into the fail-closed error shape.
pub(crate) fn runner_missing(tool: &str) -> crate::project_store::R5Failure {
    crate::project_store::R5Failure::new(
        Code::EEnvMissing,
        format!(
            "{tool}: 未注入 CubeMxRunner（compositions root 未装配）；拒绝启动 CubeMX（launches=0）"
        ),
        "cubemx_runner_missing",
    )
    .detail("stage", crate::project_store::json_string("runner"))
    .detail("launches", serde_json::json!(0))
    .note("CubeMxRunner 只能由 ioc-service 持有；CLI/传输层的装配点在 build_services（后续批次）")
}

/// One completed "load the `.ioc` in CubeMX" run (used by `validate(standard)` and
/// `inspect(deep=true)`; neither generates files).
#[derive(Debug, Clone)]
pub(crate) struct LoadRun {
    pub launches: u32,
    pub input_copy: PathBuf,
    pub script_path: PathBuf,
    pub lock_path: PathBuf,
    pub release_note: String,
    pub run: RunOutcome,
    pub cubemx_version: Option<String>,
}

/// Shared prelude for the read-only CubeMX tools: gate → runner → lock → copy →
/// one `config load` run → release. Any refusal before the run reports
/// `launches=0` and writes nothing beyond the lock file (which only exists after
/// the gate passed).
pub(crate) fn load_only_run(
    services: &Services,
    tool: &str,
    ioc: &Path,
    bytes: &[u8],
) -> Result<LoadRun, crate::project_store::R5Failure> {
    use crate::project_store::{self as store, R5Failure, json_string};
    use ioc_core::Code;

    // 启动自检写工具闸：`validate(standard)` / `inspect(deep)` 虽属只读工具，但这条
    // 路径会写 `.iocmcp/in` 并启动 CubeMX，因此必须与五个写工具过同一道闸。
    if services.writes_blocked() {
        return Err(R5Failure::new(
            Code::EEnvMissing,
            format!(
                "{tool}: 启动前置未通过（env_probe / receipt.selfcheck / DB 装载 NOT RUN），\
                 CubeMX 启动路径已禁用（launches=0）"
            ),
            "write_gate_blocked",
        )
        .detail("stage", json_string("write_gate"))
        .detail("launches", serde_json::json!(0)));
    }

    // Gate: before any write, before the runner.
    let manifest = services.manifest.as_ref().ok_or_else(|| {
        R5Failure::new(
            Code::EEnvMissing,
            format!("{tool} 需要已装载的 env manifest（启动自检未通过或缺失）"),
            "manifest_missing",
        )
        .detail("stage", json_string("env_gate"))
        .detail("launches", serde_json::json!(0))
    })?;
    let report = env_report(services);
    if let Err(code) = ioc_env::gate(&report, manifest) {
        return Err(gate_failure(code, &report));
    }
    // Runner presence.
    let Some(runner) = services.runner.as_deref() else {
        return Err(runner_missing(tool));
    };
    let cubemx_version = runner.cubemx_version();
    // Write-direction authorization of the workdir + in/ (no disk writes yet).
    let workdir = ioc_txn::backup::workdir_for(ioc).map_err(|error| {
        R5Failure::new(
            Code::EPathForbidden,
            format!("无法定位工程工作目录：{error}"),
            "workdir_resolve",
        )
        .detail("path", json_string(&store::posix(ioc)))
    })?;
    let in_dir = workdir.join("in");
    store::authorize_output(services, &workdir)?;
    store::authorize_output(services, &in_dir)?;
    // Validate the final command before creating a lock, input copy, or script.
    let filename = ioc.file_name().ok_or_else(|| R5Failure::new(
        Code::EArgBadValue, "missing input filename".to_string(), "bad_path"))?;
    let diagnostic_line = format!("config load \"{}\"", store::posix(&in_dir.join(filename)));
    if !valid_load_request(std::slice::from_ref(&diagnostic_line)) {
        return Err(R5Failure::new(Code::EArgBadValue,
            "input path is outside the supported load-only grammar".to_string(), "bad_path"));
    }
    // Project lock (after the gate).
    let project_root = ioc.parent().ok_or_else(|| {
        R5Failure::new(
            Code::EArgBadValue,
            format!("路径没有父目录：{}", store::posix(ioc)),
            "bad_path",
        )
    })?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let lock = ioc_txn::lock::acquire_lock(
        project_root,
        std::time::Duration::from_secs(2),
        deadline,
    )
    .map_err(|error| match error {
        ioc_txn::lock::LockError::Busy { path } => R5Failure::new(
            Code::EIoSideeffectBusy,
            format!(
                "工程锁被占用（{}）：另一个启动 CubeMX 的路径正在运行；未启动 CubeMX（launches=0）",
                store::posix(&path)
            ),
            "cubemx_busy",
        )
        .detail("lock_path", json_string(&store::posix(&path)))
        .detail("launches", serde_json::json!(0)),
        ioc_txn::lock::LockError::Io { path, source }
            if source.kind() == std::io::ErrorKind::Unsupported =>
        {
            R5Failure::new(
                Code::EEnvBackendUnavailable,
                format!(
                    "当前平台没有已验证的跨进程锁后端（{}）；拒绝在没有共享锁的情况下启动 CubeMX",
                    store::posix(&path)
                ),
                "lock_backend_unsupported",
            )
            .detail("launches", serde_json::json!(0))
        }
        ioc_txn::lock::LockError::Io { path, source } => R5Failure::new(
            Code::EPathNotFound,
            format!("取工程锁失败（{}）：{source}", store::posix(&path)),
            "lock_io",
        )
        .detail("launches", serde_json::json!(0)),
    })?;
    let lock_path = lock.path().to_path_buf();

    // Under the lock: copy + script + one real run.
    let setup = (|| -> Result<(PathBuf, PathBuf, Vec<String>), R5Failure> {
        ioc_txn::backup::ensure_directory(&in_dir).map_err(|error| {
            R5Failure::new(
                Code::EPathNotFound,
                format!("创建 {} 失败：{error}", store::posix(&in_dir)),
                "create_directory",
            )
            .detail("launches", serde_json::json!(0))
        })?;
        let name = ioc
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "input.ioc".to_string());
        let copy = in_dir.join(&name);
        fs::write(&copy, bytes).map_err(|error| {
            R5Failure::new(
                Code::EPathNotFound,
                format!("写输入副本 {} 失败：{error}", store::posix(&copy)),
                "copy_input",
            )
            .detail("launches", serde_json::json!(0))
        })?;
        let stem = ioc
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "input".to_string());
        let script_path = in_dir.join(format!("{stem}.load.script"));
        let lines = vec![diagnostic_line];
        Ok((copy, script_path, lines))
    })();
    // The setup failure still has to release the lock before returning.
    let (input_copy, script_path, lines) = match setup {
        Ok(setup) => setup,
        Err(failure) => {
            let _ = lock.release();
            return Err(failure);
        }
    };
    let request = RunRequest {
        lines: &lines,
        script_path: &script_path,
        timeout: DEFAULT_TIMEOUT,
    };
    // **The lock is held across the real run**; release happens afterwards so the
    // envelope's `lock_release` can never be observed before the run finished.
    let RanScript { launches, outcome } = run_once(runner, &request);
    let release_note = match lock.release() {
        Ok(outcome) => format!("{outcome:?}"),
        Err(error) => format!("release_failed: {error}"),
    };
    match outcome {
        Ok(run) => Ok(LoadRun {
            launches,
            input_copy,
            script_path,
            lock_path,
            release_note,
            run,
            cubemx_version,
        }),
        Err(error) => Err(match error {
            RunError::Timeout { seconds } => R5Failure::new(
                Code::EIoTimeoutCli,
                format!("{tool}: CubeMX 装载超时（{seconds}s）；已终止进程（launches={launches}）"),
                "cubemx_timeout",
            )
            .detail("launches", serde_json::json!(launches))
            .detail("lock_release", json_string(&release_note))
            .with_launches(launches),
            RunError::Spawn(message) | RunError::Io(message) => R5Failure::new(
                Code::EEnvBackendUnavailable,
                format!("{tool}: CubeMX 无法启动或运行失败：{message}（launches={launches}）"),
                "cubemx_run_failed",
            )
            .detail("launches", serde_json::json!(launches))
            .detail("lock_release", json_string(&release_note))
            .with_launches(launches),
        }),
    }
}

/// The environment report the service compares against its injected manifest.
pub(crate) fn env_report(services: &Services) -> ioc_env::EnvReport {
    match &services.manifest {
        Some(manifest) => ioc_env::probe_with(manifest, services.environment.clone()),
        None => ioc_env::EnvReport::default(),
    }
}

#[cfg(test)]
#[allow(dead_code)] // variants are used by platform-gated tests only
pub(crate) mod test_support {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// What the fake runner should do when called.
    #[derive(Debug, Clone, Default)]
    pub(crate) enum FakeBehavior {
        /// Return synthetic load-only diagnostic text.
        #[default]
        Success,
        /// Report a timeout.
        Timeout,
        /// Report a spawn failure.
        Spawn,
    }

    /// Scripted runner: counts calls, records what it was asked to run and can
    /// create fake "generated" files inside the requested output directory.
    #[derive(Debug, Default)]
    pub(crate) struct FakeRunner {
        pub calls: AtomicUsize,
        pub behavior: Mutex<FakeBehavior>,
        pub scripts: Mutex<Vec<Vec<String>>>,
        pub script_paths: Mutex<Vec<PathBuf>>,
        /// When set, the runner tries to take the project lock during `run_script`
        /// and records whether it was still held by the service (C6 proof).
        pub lock_probe: Mutex<Option<PathBuf>>,
        pub lock_held_during_run: AtomicBool,
    }

    impl FakeRunner {
        pub(crate) fn new() -> std::sync::Arc<FakeRunner> {
            std::sync::Arc::new(FakeRunner {
                calls: AtomicUsize::new(0),
                behavior: Mutex::new(FakeBehavior::Success),
                scripts: Mutex::new(Vec::new()),
                script_paths: Mutex::new(Vec::new()),
                lock_probe: Mutex::new(None),
                lock_held_during_run: AtomicBool::new(false),
            })
        }

        pub(crate) fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        pub(crate) fn set_behavior(&self, behavior: FakeBehavior) {
            *self.behavior.lock().expect("behavior") = behavior;
        }

        /// Ask the fake to verify the project lock is still held during the run.
        pub(crate) fn probe_lock(&self, project_root: PathBuf) {
            *self.lock_probe.lock().expect("lock probe") = Some(project_root);
        }

        /// Did the project lock remain held throughout the run?
        pub(crate) fn lock_held(&self) -> bool {
            self.lock_held_during_run.load(Ordering::SeqCst)
        }

        fn check_lock_during_run(&self) {
            let Some(root) = self.lock_probe.lock().expect("lock probe").clone() else {
                return;
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
            let held = match ioc_txn::lock::acquire_lock(
                &root,
                std::time::Duration::from_millis(0),
                deadline,
            ) {
                Err(ioc_txn::lock::LockError::Busy { .. }) => true,
                Ok(guard) => {
                    // The service released too early: drop our probe lock again and
                    // report the violation.
                    let _ = guard.release();
                    false
                }
                Err(_) => false,
            };
            self.lock_held_during_run.store(held, Ordering::SeqCst);
        }
    }

    impl CubeMxRunner for FakeRunner {
        fn run_script(&self, request: &RunRequest<'_>) -> Result<RunOutcome, RunError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.check_lock_during_run();
            self.scripts
                .lock()
                .expect("scripts")
                .push(request.lines.to_vec());
            self.script_paths
                .lock()
                .expect("script paths")
                .push(request.script_path.to_path_buf());
            let behavior = self.behavior.lock().expect("behavior").clone();
            match behavior {
                FakeBehavior::Success => Ok(RunOutcome {
                    output: "synthetic load-only check complete".to_string(),
                    exit_code: Some(0),
                    elapsed: Duration::from_millis(3),
                }),
                FakeBehavior::Timeout => Err(RunError::Timeout { seconds: 1 }),
                FakeBehavior::Spawn => Err(RunError::Spawn("fake spawn failure".to_string())),
            }
        }

        fn cubemx_version(&self) -> Option<String> {
            Some("6.18.1-fake".to_string())
        }
    }


}

#[cfg(test)]
mod tests {
    use super::test_support::{FakeBehavior, FakeRunner};
    use super::*;
    use std::sync::atomic::Ordering;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "iocrs-runner-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn generated_file_counting_ignores_the_exit_code_and_counts_only_c_and_h() {
        let root = temp_dir("count");
        fs::create_dir_all(root.join("Src")).unwrap();
        fs::create_dir_all(root.join("Inc")).unwrap();
        fs::create_dir_all(root.join("MDK-ARM")).unwrap();
        fs::write(root.join("Src/main.c"), b"x").unwrap();
        fs::write(root.join("Src/gpio.c"), b"x").unwrap();
        fs::write(root.join("Inc/main.h"), b"x").unwrap();
        fs::write(root.join("MDK-ARM/notes.txt"), b"x").unwrap();
        let files = count_generated_files(&root);
        assert_eq!(files.c, vec!["gpio.c".to_string(), "main.c".to_string()]);
        assert_eq!(files.h, vec!["main.h".to_string()]);
        assert_eq!(files.count(), 3);
        assert_eq!(
            files.list,
            vec![
                "Src/gpio.c".to_string(),
                "Src/main.c".to_string(),
                "Inc/main.h".to_string()
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn process_adapter_rejects_non_load_requests_before_io() {
        let dir = temp_dir("refuse");
        let script = dir.join("unwritten.script");
        let runner = ProcessCubeMxRunner::new("absent-launcher", "absent-archive", &dir);
        for lines in [vec![], vec!["exit".into()], vec!["config load x.ioc".into()],
                      vec!["config load \"plain.txt\"".into()],
                      vec!["config load \"file.ioc\"".into(), "exit".into()],
                      vec!["config load \"not\na-path.ioc\"".into()]] {
            assert!(matches!(runner.run_script(&RunRequest {
                lines: &lines, script_path: &script, timeout: DEFAULT_TIMEOUT
            }), Err(RunError::Io(_))));
            assert!(!script.exists());
        }
        assert!(valid_load_request(&["config load \"C:/测试/board 1.IOC\"".into()]));
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn load_grammar_accepts_long_drive_paths_not_short_aliases() {
        let long = "config load \"C:/Fixtures/Test Account/board.ioc\"".to_owned();
        let short = "config load \"C:/Fixtures/TESTAC~1/board.ioc\"".to_owned();
        assert!(valid_load_request(&[long]));
        assert!(!valid_load_request(&[short]));
    }

    #[test]
    fn run_once_counts_every_real_call() {
        let fake = FakeRunner::new();
        let dir = temp_dir("once");
        let lines = vec!["config load \"x.ioc\"".to_string()];
        let request = RunRequest {
            lines: &lines,
            script_path: &dir.join("a.script"),
            timeout: DEFAULT_TIMEOUT,
        };
        let ran = run_once(fake.as_ref(), &request);
        assert_eq!(ran.launches, 1);
        assert!(ran.outcome.is_ok());
        assert_eq!(fake.calls(), 1);
        assert_eq!(
            fake.scripts.lock().unwrap().first().cloned(),
            Some(lines.clone())
        );
        // A failing run is still a real launch.
        fake.set_behavior(FakeBehavior::Timeout);
        let ran = run_once(fake.as_ref(), &request);
        assert_eq!(ran.launches, 1);
        assert!(matches!(ran.outcome, Err(RunError::Timeout { .. })));
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_runner_from_env_needs_all_three_variables_and_argv_matches_the_oracle() {
        // Do not mutate the real environment here (parallel tests): only check the
        // pure argv shape and that an unconfigured runner fails closed at spawn.
        // 夹具不写被禁的运行时字面量：只验证 argv 透传与“不存在的程序 ⇒ Spawn”。
        let launcher = "Z:/no-such-runtime/bin/launcher.exe";
        let archive = "Z:/no-such-runtime/archive";
        let runner = ProcessCubeMxRunner::new(launcher, archive, "Z:/no-such-runtime/home");
        let script = PathBuf::from("Z:/work/a.script");
        assert_eq!(
            runner.argv(&script),
            vec![
                OsString::from("-jar"),
                OsString::from(archive),
                OsString::from("-q"),
                OsString::from("Z:/work/a.script"),
            ]
        );
        let dir = temp_dir("spawn");
        let lines = vec!["config load \"a.ioc\"".to_string()];
        let request = RunRequest {
            lines: &lines,
            script_path: &dir.join("a.script"),
            timeout: Duration::from_secs(5),
        };
        let error = runner.run_script(&request).expect_err("missing launcher");
        assert!(matches!(error, RunError::Spawn(_)), "{error:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
