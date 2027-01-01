//! R5 服务层的工程存储装配与错误信封（`plan_changes` / `apply_changes` 共用）。
//!
//! 这里集中三件事，避免两个工具各写一份「差不多」的路径与错误逻辑：
//!

use crate::Services;
use ioc_core::{Code, Envelope, Issue, Severity, Tool};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// `plan_changes` / `apply_changes` 的一次拒绝（已定型为公开码 + details）。
#[derive(Debug)]
pub(crate) struct R5Failure {
    code: Code,
    message: String,
    reason: String,
    details: Vec<(&'static str, Value)>,
    data: Vec<(&'static str, Value)>,
    notes: Vec<String>,
    /// Envelope `launches` (default 0: refusals never launch CubeMX).
    launches: u32,
    /// Optional `issues[0].target`; plan table A uses it to name the rejected field.
    issue_target: Option<String>,
}

impl R5Failure {
    pub(crate) fn new(
        code: Code,
        message: impl Into<String>,
        reason: impl Into<String>,
    ) -> R5Failure {
        R5Failure {
            code,
            message: message.into(),
            reason: reason.into(),
            details: Vec::new(),
            data: Vec::new(),
            notes: Vec::new(),
            launches: 0,
            issue_target: None,
        }
    }

    pub(crate) fn detail(mut self, key: &'static str, value: Value) -> R5Failure {
        self.details.push((key, value));
        self
    }

    /// Override the envelope `launches` (only for failures that really ran CubeMX).
    pub(crate) fn with_launches(mut self, launches: u32) -> R5Failure {
        self.launches = launches;
        self
    }

    pub(crate) fn data(mut self, key: &'static str, value: Value) -> R5Failure {
        self.data.push((key, value));
        self
    }

    pub(crate) fn note(mut self, note: impl Into<String>) -> R5Failure {
        self.notes.push(note.into());
        self
    }

    /// Name the field this refusal points at (`issues[0].target`). The
    /// serialized shape only changes for refusals that opt in.
    pub(crate) fn issue_target(mut self, target: impl Into<String>) -> R5Failure {
        self.issue_target = Some(target.into());
        self
    }

    /// 折成 16 键错误信封：恰一条 `severity=error` / `rule=null` 的 issue，
    /// `details.reason` 恒在，`launches=0`。
    pub(crate) fn into_envelope(self, tool: Tool) -> Envelope {
        let mut issue = Issue::new(
            self.code,
            Severity::Error,
            None::<String>,
            self.message.clone(),
        );
        issue.target = self.issue_target;
        let mut envelope = Envelope::from_code_issues(self.code, vec![issue], tool)
            .with_message(self.message)
            .with_launches(self.launches)
            .with_detail("reason", json_string(&self.reason));
        for (key, value) in self.details {
            envelope = envelope.with_detail(key, value);
        }
        for (key, value) in self.data {
            envelope = envelope.with_data(key, value);
        }
        for note in self.notes {
            envelope = envelope.with_note(note);
        }
        envelope
    }
}

/// `Value::String` 的简写（details 里大量使用）。
pub(crate) fn json_string(text: &str) -> Value {
    Value::String(text.to_string())
}

/// 规范 POSIX 形态（信封与 plan 记录里都用它；Windows 盘符保持 `C:/...`）。
pub(crate) fn posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// `allowed_roots` 的 POSIX 形态列表（错误 details 用）。
fn posix_roots(roots: &[PathBuf]) -> Value {
    Value::Array(
        roots
            .iter()
            .map(|root| Value::String(posix(root)))
            .collect(),
    )
}

/// 读授权：S1/S2 + 静态核对 + 「必须是普通文件」。
pub(crate) fn authorize_input(services: &Services, raw: &str) -> Result<PathBuf, R5Failure> {
    let path = ioc_core::guard::guard_with_reason(Path::new(raw), &services.allowed_roots, false)
        .map_err(|forbidden| {
            R5Failure::new(
                Code::EPathForbidden,
                format!("路径被安全策略拒绝：{}", forbidden.reason),
                "path_forbidden",
            )
            .detail("path", json_string(&posix(&forbidden.path)))
            .detail("allowed_roots", posix_roots(&forbidden.roots))
        })?;
    verify_plain_input(&path)?;
    Ok(path)
}

/// 写授权：S1/S2（写方向；`C:\ST\STM32CubeMX` 一律拒绝）。
pub(crate) fn authorize_output(services: &Services, path: &Path) -> Result<PathBuf, R5Failure> {
    ioc_core::guard::guard_with_reason(path, &services.allowed_roots, true).map_err(|forbidden| {
        R5Failure::new(
            Code::EPathForbidden,
            format!("写入路径被安全策略拒绝：{}", forbidden.reason),
            "path_forbidden",
        )
        .detail("path", json_string(&posix(&forbidden.path)))
        .detail("allowed_roots", posix_roots(&forbidden.roots))
    })
}

/// 静态核对：目标本身是普通文件，整条祖先链都是普通目录（无 symlink/reparse）。
pub(crate) fn verify_plain_input(path: &Path) -> Result<(), R5Failure> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        R5Failure::new(
            Code::EPathNotFound,
            format!("读取 {} 失败：{error}", path.display()),
            "input_metadata",
        )
        .detail("path", json_string(&posix(path)))
    })?;
    if metadata.file_type().is_symlink() || is_reparse(&metadata) || !metadata.is_file() {
        return Err(R5Failure::new(
            Code::EPathForbidden,
            format!("目标不是普通文件（link/reparse/目录一律拒绝）：{}", path.display()),
            "not_plain_file",
        )
        .detail("path", json_string(&posix(path))));
    }
    for ancestor in path.ancestors().skip(1) {
        let metadata = match fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) => {
                return Err(R5Failure::new(
                    Code::EPathNotFound,
                    format!("祖先 {} 无法核对：{error}", ancestor.display()),
                    "ancestor_metadata",
                )
                .detail("path", json_string(&posix(ancestor))));
            }
        };
        if metadata.file_type().is_symlink() || is_reparse(&metadata) || !metadata.is_dir() {
            return Err(R5Failure::new(
                Code::EPathForbidden,
                format!("祖先不是普通目录（link/reparse 拒绝）：{}", ancestor.display()),
                "not_plain_directory",
            )
            .detail("path", json_string(&posix(ancestor))));
        }
    }
    Ok(())
}

pub(crate) fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

/// 读整份 `.ioc`（一次读；调用方拿它算 sha 并解析）。
pub(crate) fn read_input(path: &Path) -> Result<Vec<u8>, R5Failure> {
    fs::read(path).map_err(|error| {
        R5Failure::new(
            Code::EPathNotFound,
            format!("读取 {} 失败：{error}", path.display()),
            "read_input",
        )
        .detail("path", json_string(&posix(path)))
    })
}

/// `<源文件父目录>/.iocmcp` 与两个事务子目录的**写**授权（不创建任何东西）。
///
/// `apply_changes` 在取锁之前调用它：`guard` 的**读**方向对 `C:\ST\STM32CubeMX`
/// 下的路径无条件放行（S2 只禁写），所以只做 `authorize_input` 会让 apply 在受保护
/// 位置创建 `.iocmcp`/备份/回执。这里把接下来真正要写的三个目录先过一遍写授权；
/// 任一处命中 S2/S1 ⇒ 零落盘拒绝。
pub(crate) fn authorize_workdir(
    services: &Services,
    ioc_path: &Path,
) -> Result<PathBuf, R5Failure> {
    let workdir = ioc_txn::backup::workdir_for(ioc_path).map_err(|error| {
        R5Failure::new(
            Code::EPathForbidden,
            format!("无法定位工程工作目录：{error}"),
            "workdir_resolve",
        )
        .detail("path", json_string(&posix(ioc_path)))
    })?;
    let authorized = authorize_output(services, &workdir)?;
    for sub in [
        ioc_txn::backup::BACKUP_DIR_NAME,
        ioc_txn::backup::RECEIPT_DIR_NAME,
    ] {
        authorize_output(services, &authorized.join(sub))?;
    }
    Ok(authorized)
}

/// Refuse public writes while the project has an unfinished private edit.
/// This read-only probe treats any leaf as occupied; an I/O error is not absence.
pub(crate) fn require_no_pending_edit(
    workdir: &Path,
    code: Code,
    stage: &str,
) -> Result<(), R5Failure> {
    let failure = match ioc_txn::edit::pending_exists(workdir) {
        Ok(false) => return Ok(()),
        Ok(true) => R5Failure::new(
            code,
            "工程存在未完成的私有编辑事务，拒绝本次写入；请先核查事务状态",
            "private_edit_pending",
        ),
        Err(error) => R5Failure::new(
            code,
            format!("无法确认工程是否存在未完成的私有编辑事务，拒绝本次写入：{error}"),
            "private_edit_pending_probe_failed",
        ),
    };
    Err(failure
        .detail("stage", json_string(stage))
        .detail("workdir", json_string(&posix(workdir)))
        .detail("committed", Value::Bool(false)))
}

/// `<源文件父目录>/.iocmcp/<sub>`：先写授权，再创建（含祖先静态核对）。
pub(crate) fn project_subdir(
    services: &Services,
    ioc_path: &Path,
    name: &str,
) -> Result<PathBuf, R5Failure> {
    let workdir = ioc_txn::backup::workdir_for(ioc_path).map_err(|error| {
        R5Failure::new(
            Code::EPathForbidden,
            format!("无法定位工程工作目录：{error}"),
            "workdir_resolve",
        )
        .detail("path", json_string(&posix(ioc_path)))
    })?;
    let directory = workdir.join(name);
    let authorized = authorize_output(services, &directory)?;
    ioc_txn::backup::ensure_directory(&authorized).map_err(|error| {
        R5Failure::new(
            Code::EPathNotFound,
            format!("创建 {} 失败：{error}", authorized.display()),
            "create_directory",
        )
        .detail("path", json_string(&posix(&authorized)))
    })?;
    Ok(authorized)
}
