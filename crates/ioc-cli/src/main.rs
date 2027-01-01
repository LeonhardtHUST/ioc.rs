//! Public-profile stdio MCP and CLI dispatch. Diagnostics go to stderr.

mod cli;
mod db;
mod property_diff;

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

/// 用法文本。保持与 B7 发布说明一致，避免 MCP client 配置写错。
const USAGE: &str = "\
ioc — .ioc inspection and validation (stdio MCP or CLI)
  ioc [serve]              start the MCP server; diagnostics go to stderr
  ioc cli inspect|inspect_ioc FILE [--deep] [--with-issues]
  ioc cli validate|validate_ioc FILE [--tier static|standard] [--no-ipdb]
  ioc cli plan|plan_changes, apply|apply_changes, rollback|rollback_ioc TOOL_ARGS
  ioc cli env_probe        report an explicitly supplied environment
  ioc cli generate|generate_project, generate_offline: unavailable; no files or launches
  ioc diff FILE FILE       compare property values (exit 0 equal, 1 different, 2 error)
  ioc-text --help          separate byte-preserving text utility
IOCRS_ALLOWED_ROOTS limits project access (default: current directory).
IOCRS_DB_ROOT opts into reading a local DB. No DB is bundled or autodiscovered.
IOCRS_ENV_MANIFEST opts into environment checks and standard installation discovery.
Without it, no startup probe runs and write-capable tools remain blocked.
Deep/standard require an explicitly configured licensed local runner; they never generate.
";
/// 入口。返回进程退出码。
fn main() {
    let code = run(&std::env::args_os().collect::<Vec<OsString>>());
    std::process::exit(code);
}

/// 按 argv 分派。`run` 与 `main` 分离，便于 B7 的集成测试直接调用。
pub fn run(argv: &[OsString]) -> i32 {
    let args: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

    if args.is_empty() || args[0] == "serve" {
        return serve_stdio();
    }
    match args[0].as_str() {
        "--help" | "-h" | "help" => {
            print!("{USAGE}");
            let _ = io::stdout().flush();
            0
        }
        "cli" => shim(&args[1..]),
        "diff" => property_diff::run(&argv[2..]),
        other => {
            eprintln!("ioc: unknown subcommand `{other}`; try `ioc --help`");
            2
        }
    }
}

/// stdio serve 的运行配置。
///
/// `cwd` 都取不到时返回 `None`（启动前置失败，区别于 B3 自检降级）。
fn serve_config() -> Option<(Vec<PathBuf>, Option<PathBuf>)> {
    let roots = match std::env::var_os("IOCRS_ALLOWED_ROOTS") {
        Some(value) => std::env::split_paths(&value).collect(),
        None => vec![std::env::current_dir().ok()?],
    };
    let manifest = std::env::var_os("IOCRS_ENV_MANIFEST")
        .filter(|v| !v.is_empty()).map(PathBuf::from);
    Some((roots, manifest))
}

/// 构造 [`ioc_service::Services`]：**生产 DB 装配 + B3 启动自检链**。
///
/// 顺序按 ARCH §10.10.6：先 [`db::assemble`] 只读装载 DB（或明确 NOT RUN），
/// 再 `Services::new(db, allowed_roots)`，最后 `ioc_mcp::boot(BootConfig{base,..})`。
///
/// `boot_default` 依次跑 `env_probe → receipt.selfcheck → register_tools`；任一步
/// 失败按 **B3 已放行语义降级**（`write_tools_enabled=false`、只读工具与握手照常），
/// 绝不因此阻塞 serve。**DB 失败另加一条 `db_load` step**：同样只降级、不阻塞，
/// 但写工具因此 fail closed（空库不得让 DB 相关校验静默通过）。摘要与失败步骤只写 stderr。
fn build_services() -> Option<ioc_service::Services> {
    let (allowed_roots, manifest_path) = serve_config()?;
    let assembly = db::assemble();
    eprintln!("ioc: {}", assembly.summary);
    if !assembly.loaded {
        eprintln!(
            "ioc: DB NOT RUN: G5b 的 DB 相关判定降级披露；写工具 fail closed（只读工具与握手照常）"
        );
    }
    let db_detail = assembly.summary.clone();
    let base = ioc_service::Services::new(assembly.db, allowed_roots.clone());
    let Some(manifest_path) = manifest_path else {
        // Absence is not permission to enable writes or inspect installed applications.
        let mut services = base;
        services.write_tools_enabled = false;
        services.runner = runner_from_env();
        eprintln!("ioc: no IOCRS_ENV_MANIFEST; environment gate NOT RUN; writes disabled");
        return Some(services);
    };
    let mut config = ioc_mcp::BootConfig::with_detect(allowed_roots, manifest_path);
    config.base = base;
    let mut outcome = ioc_mcp::boot(config);
    outcome.steps.push(ioc_mcp::BootStep {
        name: "db_load",
        ok: assembly.loaded,
        detail: db_detail,
    });
    outcome.services.write_tools_enabled = outcome.steps.iter().all(|step| step.ok);
    outcome.services.runner = runner_from_env();
    outcome.services.apply_verified_write =
        std::env::var_os(ioc_service::VERIFIED_WRITE_ENV).is_some_and(|value| value == "1");
    eprintln!("ioc: {}", outcome.summary());
    for step in outcome.failed_steps() {
        eprintln!("ioc: boot step `{}` FAILED: {}", step.name, step.detail);
    }
    Some(outcome.services)
}

/// 在可注入的 reader/writer 上用**同一个** `ServiceDispatcher` 跑帧循环。
///
/// 生产路径 [`serve_stdio`] 调 `ioc_mcp::serve_stdio`（它内部就是
/// `ioc_mcp::serve` 加 stdin/stdout 锁）；这里把同样的 `serve` 暴露给
/// `Cursor` 单测，保证帧级端到端测试与生产用的是同一套分发与帧编解码。
pub fn serve_session<R: BufRead, W: Write>(
    services: &ioc_service::Services,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), ioc_mcp::McpError> {
    let dispatcher = ioc_mcp::ServiceDispatcher(services);
    ioc_mcp::serve(&dispatcher, reader, writer)
}

/// stdio MCP serve 分支（阶段 A-2 真接线）。
///
/// 构造 `Services` + `ServiceDispatcher` 后调 `ioc_mcp::serve_stdio` 进入真实
/// stdin/stdout 帧循环。`McpError`（帧/IO/协议错）与启动前置失败按 B3 语义
/// 返回非零退出码；对端正常关闭（EOF）返回 0。诊断只写 stderr。
fn serve_stdio() -> i32 {
    let Some(services) = build_services() else {
        eprintln!("ioc: cannot determine current working directory; refusing to serve");
        return 2;
    };
    let dispatcher = ioc_mcp::ServiceDispatcher(&services);
    match ioc_mcp::serve_stdio(&dispatcher) {
        Ok(()) => 0,
        Err(ioc_mcp::McpError::Eof) => 0,
        Err(error) => {
            eprintln!("ioc: stdio MCP transport error: {error}");
            1
        }
    }
}

/// D8 shim：八个工具均走真实服务；别名与 MCP 全名指向同一个 `Tool`。
/// 每个入口先查 argv 形态，再用统一启动装配；不会因工具入参扩大 `allowed_roots`。
fn shim(args: &[String]) -> i32 {
    use ioc_core::Tool;

    let Some((name, argv)) = args.split_first() else {
        eprintln!(
            "ioc cli: missing <tool>; expected one of inspect/plan/apply/validate/generate/rollback/generate_offline/env_probe (MCP full names such as plan_changes/inspect_ioc are also accepted)"
        );
        return 2;
    };
    match cli_route(name) {
        Some(Tool::InspectIoc) => inspect_cli(argv),
        Some(tool @ (Tool::GenerateOffline | Tool::GenerateProject)) => generation_unavailable(tool),
        Some(Tool::PlanChanges) => plan_changes_cli(argv),
        Some(Tool::ApplyChanges) => apply_changes_cli(argv),
        Some(Tool::RollbackIoc) => rollback_ioc_cli(argv),
        Some(Tool::ValidateIoc) => validate_ioc_cli(argv),
        Some(Tool::EnvProbe) => env_probe_cli(argv),
        None => {
            eprintln!("ioc cli: unknown tool `{name}`; try `ioc --help`");
            2
        }
    }
}

/// MCP 全名复用契约表；这里仅登记 D8 短名。
fn cli_route(tool: &str) -> Option<ioc_core::Tool> {
    use ioc_core::Tool;

    Some(match tool {
        "inspect" => Tool::InspectIoc,
        "plan" => Tool::PlanChanges,
        "apply" => Tool::ApplyChanges,
        "rollback" => Tool::RollbackIoc,
        "generate" => Tool::GenerateProject,
        "validate" => Tool::ValidateIoc,
        full => return Tool::from_name(full),
    })
}

fn env_probe_cli(argv: &[String]) -> i32 {
    const HELP: &str = "Usage: ioc cli env_probe [-h|--help]\n\
        Reports environment and manifest differences without starting CubeMX.\n";
    match argv {
        [] => run_cli_tool(ioc_core::Tool::EnvProbe, "env_probe", &serde_json::json!({})),
        [flag] if flag == "-h" || flag == "--help" => {
            eprint!("{HELP}");
            0
        }
        _ => {
            eprintln!("ioc cli env_probe: does not accept arguments\n{HELP}");
            2
        }
    }
}

/// `ioc cli plan_changes`：argv → `Services::dispatch` → 16 键信封。
fn plan_changes_cli(args: &[String]) -> i32 {
    let tool_args = match cli::parse_plan_changes(args) {
        Ok(tool_args) => tool_args,
        Err(error) if error == "__HELP__" => {
            eprint!("{}", cli::PLAN_CHANGES_USAGE);
            return 0;
        }
        Err(error) => {
            eprintln!("ioc cli plan_changes: {error}");
            eprint!("{}", cli::PLAN_CHANGES_USAGE);
            return 2;
        }
    };
    run_cli_tool(ioc_core::Tool::PlanChanges, "plan_changes", &tool_args)
}

/// `ioc cli apply_changes`：argv → `Services::dispatch` → 16 键信封。
fn apply_changes_cli(args: &[String]) -> i32 {
    let tool_args = match cli::parse_apply_changes(args) {
        Ok(tool_args) => tool_args,
        Err(error) if error == "__HELP__" => {
            eprint!("{}", cli::APPLY_CHANGES_USAGE);
            return 0;
        }
        Err(error) => {
            eprintln!("ioc cli apply_changes: {error}");
            eprint!("{}", cli::APPLY_CHANGES_USAGE);
            return 2;
        }
    };
    run_cli_tool(ioc_core::Tool::ApplyChanges, "apply_changes", &tool_args)
}

/// `ioc cli validate_ioc`：argv → `Services::dispatch` → 16 键信封。
fn validate_ioc_cli(args: &[String]) -> i32 {
    let tool_args = match cli::parse_validate_ioc(args) {
        Ok(tool_args) => tool_args,
        Err(error) if error == "__HELP__" => {
            eprint!("{}", cli::VALIDATE_IOC_USAGE);
            return 0;
        }
        Err(error) => {
            eprintln!("ioc cli validate_ioc: {error}");
            eprint!("{}", cli::VALIDATE_IOC_USAGE);
            return 2;
        }
    };
    run_cli_tool(ioc_core::Tool::ValidateIoc, "validate_ioc", &tool_args)
}

/// Refuse before inspecting arguments, reading DB/cache, or constructing any runner.
fn generation_unavailable(tool: ioc_core::Tool) -> i32 {
    let envelope = ioc_service::Services::offline(Vec::new()).dispatch(tool, serde_json::Value::Null);
    println!("{}", envelope.to_json());
    envelope.exit_code()
}

/// 由**显式三件套**构造生产 runner；任何一项缺失/空串 ⇒ `None`（fail closed）。
///
/// 纯函数便于单测：`runner_from_env()` 只是把三个 env 传进来，不做探测/兜底。
fn runner_from_values(
    java: Option<std::ffi::OsString>,
    jar: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<std::sync::Arc<dyn ioc_service::CubeMxRunner>> {
    let java = java.filter(|value| !value.is_empty())?;
    let jar = jar.filter(|value| !value.is_empty())?;
    let home = home.filter(|value| !value.is_empty())?;
    let runner = ioc_service::ProcessCubeMxRunner::new(
        std::path::PathBuf::from(java),
        std::path::PathBuf::from(jar),
        std::path::PathBuf::from(home),
    );
    Some(std::sync::Arc::new(runner) as std::sync::Arc<dyn ioc_service::CubeMxRunner>)
}

/// 生产装配：只认 `IOCRS_CUBEMX_JAVA / IOCRS_CUBEMX_JAR / IOCRS_CUBEMX_HOME`。
fn runner_from_env() -> Option<std::sync::Arc<dyn ioc_service::CubeMxRunner>> {
    runner_from_values(
        std::env::var_os(ioc_service::runner::CUBEMX_JAVA_ENV),
        std::env::var_os(ioc_service::runner::CUBEMX_JAR_ENV),
        std::env::var_os(ioc_service::runner::CUBEMX_HOME_ENV),
    )
}

/// `ioc cli rollback_ioc`：argv → `Services::dispatch` → 16 键信封。
fn rollback_ioc_cli(args: &[String]) -> i32 {
    let tool_args = match cli::parse_rollback_ioc(args) {
        Ok(tool_args) => tool_args,
        Err(error) if error == "__HELP__" => {
            eprint!("{}", cli::ROLLBACK_IOC_USAGE);
            return 0;
        }
        Err(error) => {
            eprintln!("ioc cli rollback_ioc: {error}");
            eprint!("{}", cli::ROLLBACK_IOC_USAGE);
            return 2;
        }
    };
    run_cli_tool(ioc_core::Tool::RollbackIoc, "rollback_ioc", &tool_args)
}

/// 共用：构造服务（与 serve 同源）→ 真分派 → 打印信封 + `Envelope::exit_code()`。
fn run_cli_tool(tool: ioc_core::Tool, label: &str, tool_args: &serde_json::Value) -> i32 {
    let Some(services) = build_services() else {
        eprintln!("ioc: cannot determine current working directory; refusing cli {label}");
        return 2;
    };
    match cli::run_dispatch(&services, tool, tool_args) {
        Ok((json, exit_code)) => {
            println!("{json}");
            let _ = io::stdout().flush();
            exit_code
        }
        Err(error) => {
            eprintln!("ioc cli {label}: {error}");
            2
        }
    }
}

/// `ioc cli inspect` 分支：stdout 只有一份 JSON 信封，诊断写 stderr。
fn inspect_cli(args: &[String]) -> i32 {
    let request = match cli::parse_inspect(args) {
        Ok(request) => request,
        Err(error) if error == "__HELP__" => {
            eprint!("{}", cli::INSPECT_USAGE);
            return 0;
        }
        Err(error) => {
            eprintln!("ioc cli inspect: {error}");
            eprint!("{}", cli::INSPECT_USAGE);
            return 2;
        }
    };
    let Some(services) = build_services() else {
        eprintln!("ioc: cannot determine current working directory; refusing cli inspect");
        return 2;
    };
    match cli::run_inspect(&services, &request) {
        Ok((json, exit_code)) => {
            println!("{json}");
            let _ = io::stdout().flush();
            exit_code
        }
        Err(error) => {
            eprintln!("ioc cli inspect: {error}");
            2
        }
    }
}

