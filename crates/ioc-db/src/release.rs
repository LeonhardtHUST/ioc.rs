//! 绑定 `DbIndex` 构造期根的 DB release 证据（task-176）。
//!
//! 只读 `<root>/package.xml`，不做任何目录搜索、不读环境变量、不回退
//! `DbPaths::production()`。根不是绝对路径、不是本地盘符（Windows 只接受
//! `Disk` 与 `VerbatimDisk`）、祖先链含 link/reparse、文件不是普通文件时
//! 一律显式失败。
//!
//! 顺序：先做全祖先静态无 link 检查，再做第一次 `canonicalize`；文件检查在
//! `open` 前，打开后用句柄 metadata 再确认一次。检查只能缩小竞态窗口，不能
//! 消除竞态：读取后到调用方使用之间的替换属于调用方 TOCTOU。
//!
//! 结构：根元素 `Package`（无命名空间）唯一直属 `PackDescription`（无命名空间），
//! 该元素恰有一个 `Release` 属性，形态为 `DB.` + 1..n 段十进制数字。编码只接受
//! 声明的 `UTF-8` 与 `ISO-8859-1`；UTF-8 BOM 不能与 Latin-1 声明共存；DTD、
//! 未知实体、未知编码、非法 UTF-8 一律拒绝。文件按 64 KiB + 1 实读，超限即错。

use crate::sha256::sha256_hex;
use crate::DbIndex;
use roxmltree::{Document, Error as XmlError, ParsingOptions};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// 唯一允许的 release 证据文件（DB 根的直接子文件）。
pub const RELEASE_FILE: &str = "package.xml";
/// 允许读取的最大字节数；实际读 `RELEASE_BYTE_LIMIT + 1` 来判断超限。
pub const RELEASE_BYTE_LIMIT: usize = 64 * 1024;
/// XML 声明只在文件头这段范围内扫描。
const DECLARATION_SCAN_LIMIT: usize = 512;

/// 一次读取到的 release 证据。字段全部私有，只能经只读访问器取值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbRelease {
    release: String,
    root: PathBuf,
    file_len: u64,
    file_sha256: String,
}

impl DbRelease {
    /// 形如 `DB.6.0.181` 的发布号。
    pub fn release(&self) -> &str {
        &self.release
    }

    /// 本次读取使用的规范根（Windows 上可能是 `\\?\D:\...` 形式）。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 实际读到的字节数（包含 BOM，若有）。
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// 实际读到的字节的小写十六进制 SHA-256。
    pub fn file_sha256(&self) -> &str {
        &self.file_sha256
    }
}

/// release 证据的失败面。缺根不回退，坏输入不猜测。
#[derive(Debug, Error)]
pub enum ReleaseError {
    #[error("DbIndex 没有构造期根，拒绝回退默认生产根")]
    RootMissing,
    #[error("DbIndex 根必须是绝对路径：{}", path.display())]
    RootNotAbsolute { path: PathBuf },
    #[error("DbIndex 根不可用：{}：{detail}", path.display())]
    RootUnavailable { path: PathBuf, detail: String },
    #[error("DB 根下没有 {RELEASE_FILE}：{}", path.display())]
    FileMissing { path: PathBuf },
    #[error("{} 不是普通文件：{}", RELEASE_FILE, path.display())]
    NotRegularFile { path: PathBuf },
    #[error("路径含静态 link/reparse，拒绝：{}", path.display())]
    SymlinkOrReparse { path: PathBuf },
    #[error("{} 超过 {limit} 字节上限：{}", RELEASE_FILE, path.display())]
    TooLarge { path: PathBuf, limit: usize },
    #[error("读取 {} 失败：{}：{detail}", RELEASE_FILE, path.display())]
    Io { path: PathBuf, detail: String },
    #[error("{RELEASE_FILE} 编码不受支持：{detail}")]
    Encoding { detail: String },
    #[error("{RELEASE_FILE} 含 DTD，拒绝")]
    Dtd,
    #[error("{RELEASE_FILE} 不是良构 XML：{detail}")]
    Xml { detail: String },
    #[error("{RELEASE_FILE} 结构不符合 Package/PackDescription：{detail}")]
    Shape { detail: String },
    #[error("Release 形态非法：{value:?}")]
    InvalidRelease { value: String },
}

impl DbIndex {
    /// 从构造期根读取 `<root>/package.xml` 的 `Release`。
    ///
    /// 无根（[`DbIndex::default`]）返回 [`ReleaseError::RootMissing`]；不回退
    /// 默认生产根，也不读取环境变量。
    pub fn release(&self) -> Result<DbRelease, ReleaseError> {
        let Some(root) = self.root() else {
            return Err(ReleaseError::RootMissing);
        };
        read_at(root)
    }
}

fn read_at(raw: &Path) -> Result<DbRelease, ReleaseError> {
    validate_root_path(raw)?;
    reject_link_chain(raw)?;
    let root = fs::canonicalize(raw).map_err(|error| io_error(raw, error))?;
    let root_meta = fs::metadata(&root).map_err(|error| io_error(&root, error))?;
    if !root_meta.is_dir() {
        return Err(ReleaseError::RootUnavailable {
            path: root,
            detail: "不是目录".to_string(),
        });
    }

    let file_path = root.join(RELEASE_FILE);
    let file_meta = match fs::symlink_metadata(&file_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ReleaseError::FileMissing { path: file_path });
        }
        Err(error) => return Err(io_error(&file_path, error)),
    };
    reject_link(&file_meta, &file_path)?;
    if !file_meta.is_file() {
        return Err(ReleaseError::NotRegularFile { path: file_path });
    }

    let file = File::open(&file_path).map_err(|error| io_error(&file_path, error))?;
    let handle_meta = file
        .metadata()
        .map_err(|error| io_error(&file_path, error))?;
    reject_link(&handle_meta, &file_path)?;
    if !handle_meta.is_file() {
        return Err(ReleaseError::NotRegularFile { path: file_path });
    }

    let mut bytes = Vec::with_capacity(RELEASE_BYTE_LIMIT + 1);
    let mut reader = file.take((RELEASE_BYTE_LIMIT as u64) + 1);
    reader
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(&file_path, error))?;
    if bytes.len() > RELEASE_BYTE_LIMIT {
        return Err(ReleaseError::TooLarge {
            path: file_path,
            limit: RELEASE_BYTE_LIMIT,
        });
    }

    let (has_utf8_bom, body) = split_bom(&bytes)?;
    let declared = declaration_encoding(body)?;
    let text = decode(body, has_utf8_bom, declared.as_deref())?;
    let release = parse_release(&text)?;

    let canonical_file = fs::canonicalize(&file_path).map_err(|error| io_error(&file_path, error))?;
    if canonical_file.parent() != Some(root.as_path()) {
        return Err(ReleaseError::SymlinkOrReparse { path: file_path });
    }

    Ok(DbRelease {
        release,
        root,
        file_len: bytes.len() as u64,
        file_sha256: sha256_hex(&bytes),
    })
}

fn io_error(path: &Path, error: std::io::Error) -> ReleaseError {
    ReleaseError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    }
}

fn shape(detail: impl Into<String>) -> ReleaseError {
    ReleaseError::Shape {
        detail: detail.into(),
    }
}

/// 只接受绝对路径；Windows 只接受本地盘符（`Disk` 或规范形式 `VerbatimDisk`）。
/// 显式拒绝 `..`，不做任何基于当前目录的扩充。
fn validate_root_path(path: &Path) -> Result<(), ReleaseError> {
    if !path.is_absolute() {
        return Err(ReleaseError::RootNotAbsolute {
            path: path.to_path_buf(),
        });
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ReleaseError::RootUnavailable {
            path: path.to_path_buf(),
            detail: "根路径不得含 '..'".to_string(),
        });
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let kind = path.components().next().and_then(|component| match component {
            Component::Prefix(prefix) => Some(prefix.kind()),
            _ => None,
        });
        match kind {
            Some(Prefix::Disk(_)) | Some(Prefix::VerbatimDisk(_)) => {}
            _ => {
                return Err(ReleaseError::RootUnavailable {
                    path: path.to_path_buf(),
                    detail: "只接受本地盘符路径（Disk 或 VerbatimDisk），拒绝 UNC/device 等形态"
                        .to_string(),
                });
            }
        }
    }
    Ok(())
}

/// 在第一次 `canonicalize` 之前逐段检查祖先：任何 link/reparse 都拒绝。
/// 语义镜像 `ioc-service/src/generate_offline.rs` 的 `physical()` 与
/// `ioc-ide/src/staging.rs` 的 `check_parent()`；ioc-db 不能依赖两者，因此窄复刻。
fn reject_link_chain(path: &Path) -> Result<(), ReleaseError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ReleaseError::RootUnavailable {
                    path: current,
                    detail: "路径不存在".to_string(),
                });
            }
            Err(error) => return Err(io_error(&current, error)),
        };
        reject_link(&meta, &current)?;
        if !meta.is_dir() {
            return Err(ReleaseError::RootUnavailable {
                path: current,
                detail: "祖先不是目录".to_string(),
            });
        }
    }
    Ok(())
}

fn reject_link(meta: &fs::Metadata, path: &Path) -> Result<(), ReleaseError> {
    if meta.file_type().is_symlink() {
        return Err(ReleaseError::SymlinkOrReparse {
            path: path.to_path_buf(),
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(ReleaseError::SymlinkOrReparse {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// 剥离/识别 BOM。UTF-16/32 不支持；UTF-8 BOM 返回 `true` 与剩余字节。
fn split_bom(bytes: &[u8]) -> Result<(bool, &[u8]), ReleaseError> {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return Err(ReleaseError::Encoding {
            detail: "UTF-32 BOM 不受支持".to_string(),
        });
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(ReleaseError::Encoding {
            detail: "UTF-16 BOM 不受支持".to_string(),
        });
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Ok((true, &bytes[3..]))
    } else {
        Ok((false, bytes))
    }
}

/// 只提取声明里的 `encoding`；声明结构（`version` 是否存在、属性顺序）
/// 由 roxmltree 的 tokenizer 校验（`tokenizer.rs:294-344`），本函数额外保留
/// XML 1.0 与 `standalone` yes/no 的语义检查。
fn declaration_encoding(bytes: &[u8]) -> Result<Option<String>, ReleaseError> {
    if !bytes.starts_with(b"<?xml") {
        return Ok(None);
    }
    let after = &bytes[5..];
    match after.first() {
        Some(byte) if byte.is_ascii_whitespace() => {}
        _ => return Ok(None),
    }
    let window = &after[..after.len().min(DECLARATION_SCAN_LIMIT)];
    let end = window
        .windows(2)
        .position(|pair| pair == b"?>")
        .ok_or_else(|| ReleaseError::Xml {
            detail: "XML 声明未闭合".to_string(),
        })?;
    let declaration = &window[..end];

    let mut index = 0usize;
    let mut version: Option<&[u8]> = None;
    let mut encoding: Option<&[u8]> = None;
    let mut standalone: Option<&[u8]> = None;
    while index < declaration.len() {
        while index < declaration.len() && declaration[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= declaration.len() {
            break;
        }
        let name_start = index;
        while index < declaration.len()
            && (declaration[index].is_ascii_alphanumeric()
                || matches!(declaration[index], b'_' | b'-' | b'.'))
        {
            index += 1;
        }
        if index == name_start {
            return Err(ReleaseError::Xml {
                detail: "XML 声明属性名非法".to_string(),
            });
        }
        let name = &declaration[name_start..index];
        while index < declaration.len() && declaration[index].is_ascii_whitespace() {
            index += 1;
        }
        if declaration.get(index) != Some(&b'=') {
            return Err(ReleaseError::Xml {
                detail: "XML 声明属性缺少 '='".to_string(),
            });
        }
        index += 1;
        while index < declaration.len() && declaration[index].is_ascii_whitespace() {
            index += 1;
        }
        let quote = match declaration.get(index) {
            Some(&byte) if byte == b'"' || byte == b'\'' => byte,
            _ => {
                return Err(ReleaseError::Xml {
                    detail: "XML 声明属性值缺引号".to_string(),
                });
            }
        };
        index += 1;
        let value_start = index;
        while index < declaration.len() && declaration[index] != quote {
            if !declaration[index].is_ascii() {
                return Err(ReleaseError::Encoding {
                    detail: "XML 声明含非 ASCII 字节".to_string(),
                });
            }
            index += 1;
        }
        if index >= declaration.len() {
            return Err(ReleaseError::Xml {
                detail: "XML 声明属性值未闭合".to_string(),
            });
        }
        let value = &declaration[value_start..index];
        index += 1;
        // 顺序、未知属性、重复属性由 roxmltree 的声明 tokenizer 拒绝；
        // 这里只记录需要的值，不重复实现那份规则。
        if name.eq_ignore_ascii_case(b"version") {
            version = Some(value);
        } else if name.eq_ignore_ascii_case(b"encoding") {
            encoding = Some(value);
        } else if name.eq_ignore_ascii_case(b"standalone") {
            standalone = Some(value);
        }
    }

    match version {
        Some(value) if value == b"1.0" => {}
        Some(_) => {
            return Err(ReleaseError::Xml {
                detail: "只支持 XML 1.0".to_string(),
            });
        }
        None => {
            return Err(ReleaseError::Xml {
                detail: "XML 声明缺少 version".to_string(),
            });
        }
    }
    if let Some(value) = standalone {
        if !(value.eq_ignore_ascii_case(b"yes") || value.eq_ignore_ascii_case(b"no")) {
            return Err(ReleaseError::Xml {
                detail: "standalone 只允许 yes/no".to_string(),
            });
        }
    }
    Ok(encoding.map(|value| String::from_utf8_lossy(value).to_ascii_lowercase()))
}

fn decode(bytes: &[u8], has_utf8_bom: bool, declared: Option<&str>) -> Result<String, ReleaseError> {
    if has_utf8_bom {
        match declared {
            None | Some("utf-8") => {}
            Some(other) => {
                return Err(ReleaseError::Encoding {
                    detail: format!("UTF-8 BOM 与声明编码 {other:?} 冲突"),
                });
            }
        }
    }
    match declared {
        None | Some("utf-8") => std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|error| ReleaseError::Encoding {
                detail: format!("UTF-8 解码失败：{error}"),
            }),
        Some("iso-8859-1") => Ok(bytes.iter().map(|&byte| byte as char).collect()),
        Some(other) => Err(ReleaseError::Encoding {
            detail: format!("不支持的编码声明 {other:?}"),
        }),
    }
}

fn parse_release(text: &str) -> Result<String, ReleaseError> {
    let options = ParsingOptions {
        allow_dtd: false,
        // 文件已被 RELEASE_BYTE_LIMIT 限制在 64 KiB，实际节点数随文件大小有界；
        // 不再额外引入任意节点上限（roxmltree 默认即 u32::MAX）。
        nodes_limit: u32::MAX,
        entity_resolver: None,
    };
    let document = match Document::parse_with_options(text, options) {
        Ok(document) => document,
        Err(XmlError::DtdDetected) => return Err(ReleaseError::Dtd),
        Err(error) => {
            return Err(ReleaseError::Xml {
                detail: error.to_string(),
            });
        }
    };

    let package = document
        .root()
        .first_element_child()
        .ok_or_else(|| shape("缺少根元素"))?;
    if package.tag_name().namespace().is_some() || package.tag_name().name() != "Package" {
        return Err(shape("根元素必须是 Package 且不带命名空间"));
    }
    let mut descriptions = package.children().filter(|node| {
        node.is_element()
            && node.tag_name().namespace().is_none()
            && node.tag_name().name() == "PackDescription"
    });
    let description = descriptions
        .next()
        .ok_or_else(|| shape("Package 下缺少无命名空间 PackDescription"))?;
    if descriptions.next().is_some() {
        return Err(shape("Package 下只能有一个无命名空间 PackDescription"));
    }
    // 嵌套、同辈里的 PackDescription 不参与候选，也不读取它们的 Release；
    // 只读取直属选中的 description 的 Release，避免被覆盖。
    let value = description
        .attribute("Release")
        .ok_or_else(|| shape("PackDescription 缺少 Release 属性"))?;
    validate_release(value)?;
    Ok(value.to_string())
}

fn validate_release(value: &str) -> Result<(), ReleaseError> {
    let invalid = || ReleaseError::InvalidRelease {
        value: value.to_string(),
    };
    if value.is_empty() || value != value.trim() || !value.is_ascii() {
        return Err(invalid());
    }
    let rest = value.strip_prefix("DB.").ok_or_else(invalid)?;
    for part in rest.split('.') {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SERIAL: AtomicUsize = AtomicUsize::new(0);

    fn validate_fixture_base(base: &Path) -> Result<(), String> {
        validate_root_path(base).map_err(|error| error.to_string())?;
        reject_link_chain(base).map_err(|error| error.to_string())?;
        Ok(())
    }

    fn try_fresh_root_in(base: &Path, label: &str) -> Result<PathBuf, String> {
        validate_fixture_base(base)?;
        let serial = SERIAL.fetch_add(1, Ordering::SeqCst);
        let root = base.join(format!(
            "iocrs-db-release-fix-{label}-{}-{serial}",
            std::process::id()
        ));
        if root
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(format!(
                "fixture root contains parent segment: {}",
                root.display()
            ));
        }
        if !root.is_absolute() {
            return Err(format!("fixture root is not absolute: {}", root.display()));
        }
        fs::create_dir(&root).map_err(|error| {
            format!("atomically create fixture root {}: {error}", root.display())
        })?;
        let meta = fs::symlink_metadata(&root)
            .map_err(|error| format!("stat fixture root {}: {error}", root.display()))?;
        reject_link(&meta, &root).map_err(|error| error.to_string())?;
        if !meta.is_dir() {
            return Err(format!(
                "fixture root is not a directory: {}",
                root.display()
            ));
        }
        Ok(root)
    }

    fn fresh_root(label: &str) -> PathBuf {
        try_fresh_root_in(&std::env::temp_dir(), label)
            .unwrap_or_else(|error| panic!("fixture root rejected: {error}"))
    }

    fn write_new(path: &Path, bytes: &[u8]) {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .expect("create_new fixture file");
        file.write_all(bytes).expect("write fixture file");
    }

    fn write_release_xml(root: &Path, release: &str) {
        write_new(
            &root.join(RELEASE_FILE),
            format!("<Package DBVersion=\"2.0\"><PackDescription Release=\"{release}\"/></Package>")
                .as_bytes(),
        );
    }

    fn rewrite_release_xml(root: &Path, release: &str) {
        fs::write(
            root.join(RELEASE_FILE),
            format!("<Package DBVersion=\"2.0\"><PackDescription Release=\"{release}\"/></Package>"),
        )
        .expect("rewrite package.xml");
    }

    fn index(root: &Path) -> DbIndex {
        crate::load(root).expect("load db index")
    }

    fn read(root: &Path) -> Result<DbRelease, ReleaseError> {
        index(root).release()
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("run mklink /J");
        assert!(
            output.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn write_declaration_case(label: &str, declaration: &str) -> PathBuf {
        let root = fresh_root(label);
        let xml = format!(
            "{declaration}<Package><PackDescription Release=\"DB.6.0.181\"/></Package>"
        );
        write_new(&root.join(RELEASE_FILE), xml.as_bytes());
        root
    }

    #[test]
    fn release_is_read_from_db_index_root() {
        let root = fresh_root("ok");
        write_release_xml(&root, "DB.6.0.181");
        let release = read(&root).expect("release");
        assert_eq!(release.release(), "DB.6.0.181");
        assert_eq!(
            release.file_len(),
            fs::metadata(root.join(RELEASE_FILE)).unwrap().len()
        );
        assert_eq!(release.root(), fs::canonicalize(&root).unwrap());
        assert_eq!(release.file_sha256().len(), 64);
    }

    #[test]
    fn missing_root_is_rejected_without_fallback() {
        let error = DbIndex::default().release().unwrap_err();
        assert!(matches!(error, ReleaseError::RootMissing));
    }

    #[test]
    fn relative_root_is_rejected_without_cwd_expansion() {
        let error = validate_root_path(Path::new("relative/db")).unwrap_err();
        assert!(matches!(error, ReleaseError::RootNotAbsolute { .. }));
    }

    #[test]
    fn missing_package_file_is_explicit() {
        let root = fresh_root("missing");
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::FileMissing { .. }));
    }

    #[test]
    fn package_file_must_be_regular() {
        let root = fresh_root("dir");
        fs::create_dir(root.join(RELEASE_FILE)).unwrap();
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::NotRegularFile { .. }));
    }

    #[test]
    fn oversized_file_is_rejected_before_parse() {
        let root = fresh_root("large");
        let mut bytes = vec![b' '; RELEASE_BYTE_LIMIT + 1];
        bytes[..6].copy_from_slice(b"<Packa");
        write_new(&root.join(RELEASE_FILE), &bytes);
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::TooLarge { .. }));
    }

    #[test]
    fn exact_limit_is_accepted() {
        let root = fresh_root("limit");
        let head = "<?xml version=\"1.0\"?><Package><PackDescription Release=\"DB.6.0.181\"/></Package>";
        let pad = RELEASE_BYTE_LIMIT - head.len();
        let mut text = String::from(head);
        text.push_str(&" ".repeat(pad));
        assert_eq!(text.len(), RELEASE_BYTE_LIMIT);
        write_new(&root.join(RELEASE_FILE), text.as_bytes());
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn accepts_other_direct_siblings() {
        let root = fresh_root("siblings");
        write_new(
            &root.join(RELEASE_FILE),
            b"<Package DBVersion=\"2.0\"><Meta/><PackDescription Release=\"DB.6.0.181\"/><Other/></Package>",
        );
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn accepts_long_release_digits() {
        let value = format!("DB.{}", "9".repeat(40));
        let root = fresh_root("longdigits");
        write_release_xml(&root, &value);
        assert_eq!(read(&root).unwrap().release(), value);
    }

    #[test]
    fn accepts_many_release_segments() {
        let value = format!("DB.{}", vec!["12345"; 20].join("."));
        let root = fresh_root("manysegments");
        write_release_xml(&root, &value);
        assert_eq!(read(&root).unwrap().release(), value);
    }

    #[test]
    fn nested_description_does_not_override_direct() {
        let root = fresh_root("nested-override");
        write_new(
            &root.join(RELEASE_FILE),
            b"<Package><PackDescription Release=\"DB.6.0.181\"><PackDescription Release=\"DB.9.9.9\"/></PackDescription></Package>",
        );
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn sibling_nested_description_does_not_override_direct() {
        let root = fresh_root("sibling-nested");
        write_new(
            &root.join(RELEASE_FILE),
            b"<Package><Other><PackDescription Release=\"DB.9.9.9\"/></Other><PackDescription Release=\"DB.6.0.181\"/></Package>",
        );
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn malformed_xml_is_rejected() {
        let root = fresh_root("badxml");
        write_new(&root.join(RELEASE_FILE), b"<Package");
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

    #[test]
    fn dtd_is_rejected() {
        let root = fresh_root("dtd");
        write_new(
            &root.join(RELEASE_FILE),
            b"<!DOCTYPE Package [<!ENTITY x \"y\">]><Package><PackDescription Release=\"DB.6.0.181\"/></Package>",
        );
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Dtd));
    }

    #[test]
    fn undefined_entity_is_rejected() {
        let root = fresh_root("entity");
        write_new(
            &root.join(RELEASE_FILE),
            b"<Package>&xx;<PackDescription Release=\"DB.6.0.181\"/></Package>",
        );
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

    #[test]
    fn shape_variants_are_rejected() {
        let cases: [&[u8]; 9] = [
            b"<packages><PackDescription Release=\"DB.6.0.181\"/></packages>",
            b"<Package/>",
            b"<Package><PackDescription Release=\"DB.6.0.181\"/><PackDescription Release=\"DB.6.0.181\"/></Package>",
            b"<Package><Wrap><PackDescription Release=\"DB.6.0.181\"/></Wrap></Package>",
            b"<Package><Wrap><PackDescription Release=\"DB.6.0.181\"/></Wrap><Other/></Package>",
            b"<Package><PackDescription/></Package>",
            b"<Package><PackDescription release=\"DB.6.0.181\"/></Package>",
            b"<Package><PackDescription Release=\"\"/></Package>",
            b"<Package><PackDescription Release=\" DB.6.0.181\"/></Package>",
        ];
        for (index, case) in cases.iter().enumerate() {
            let root = fresh_root(&format!("shape-{index}"));
            write_new(&root.join(RELEASE_FILE), case);
            let error = read(&root).unwrap_err();
            assert!(
                matches!(error, ReleaseError::Shape { .. } | ReleaseError::InvalidRelease { .. }),
                "case {index}: {error:?}"
            );
        }
    }

    #[test]
    fn invalid_release_forms_are_rejected() {
        for (index, value) in [
            "DB",
            "6.0.181",
            "DB.6.0.181-beta",
            "db.6.0.181",
            "DB.6.0.",
            "DB..6",
        ]
        .iter()
        .enumerate()
        {
            let root = fresh_root(&format!("invalid-{index}"));
            write_release_xml(&root, value);
            let error = read(&root).unwrap_err();
            assert!(
                matches!(error, ReleaseError::InvalidRelease { .. }),
                "{value}: {error:?}"
            );
        }
    }

    #[test]
    fn comment_and_cdata_release_lookalikes_are_ignored() {
        let root = fresh_root("comment");
        write_new(
            &root.join(RELEASE_FILE),
            b"<!-- <PackDescription Release=\"DB.9\"/> --><Package><PackDescription Release=\"DB.6.0.181\"><![CDATA[<PackDescription Release=\"DB.8\"/>]]></PackDescription></Package>",
        );
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn namespace_root_is_rejected() {
        let root = fresh_root("ns");
        write_new(
            &root.join(RELEASE_FILE),
            b"<x:Package xmlns:x=\"u\"><x:PackDescription Release=\"DB.6.0.181\"/></x:Package>",
        );
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Shape { .. }));
    }

    #[test]
    fn latin1_declaration_decodes_exactly() {
        let root = fresh_root("latin1");
        let mut bytes = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><!-- ".to_vec();
        bytes.push(0xE9);
        bytes.extend_from_slice(b" --><Package><PackDescription Release=\"DB.6.0.181\"/></Package>");
        write_new(&root.join(RELEASE_FILE), &bytes);
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn utf8_bom_is_accepted_with_utf8_declaration() {
        let root = fresh_root("bom");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Package><PackDescription Release=\"DB.6.0.181\"/></Package>",
        );
        write_new(&root.join(RELEASE_FILE), &bytes);
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn utf8_bom_with_latin1_declaration_is_rejected() {
        let root = fresh_root("bom-conflict");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><Package><PackDescription Release=\"DB.6.0.181\"/></Package>",
        );
        write_new(&root.join(RELEASE_FILE), &bytes);
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Encoding { .. }));
    }

    #[test]
    fn utf16_bom_and_unknown_encoding_are_rejected() {
        let cases: [&[u8]; 3] = [
            b"\xFF\xFE<\x00P\x00a\x00c\x00k\x00a\x00g\x00e\x00/\x00>\x00",
            b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><Package/>",
            b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><Package/>",
        ];
        for (index, case) in cases.iter().enumerate() {
            let root = fresh_root(&format!("encoding-{index}"));
            write_new(&root.join(RELEASE_FILE), case);
            let error = read(&root).unwrap_err();
            assert!(
                matches!(error, ReleaseError::Encoding { .. }),
                "case {index}: {error:?}"
            );
        }
    }

    #[test]
    fn invalid_utf8_without_declaration_is_rejected() {
        let root = fresh_root("badutf8");
        write_new(
            &root.join(RELEASE_FILE),
            b"<Package><!-- \xFF --><PackDescription Release=\"DB.6.0.181\"/></Package>",
        );
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Encoding { .. }));
    }

    #[test]
    fn refresh_rereads_file() {
        let root = fresh_root("refresh");
        write_release_xml(&root, "DB.6.0.181");
        let db = index(&root);
        assert_eq!(db.release().unwrap().release(), "DB.6.0.181");
        rewrite_release_xml(&root, "DB.6.0.182");
        assert_eq!(db.release().unwrap().release(), "DB.6.0.182");
    }

    #[test]
    fn mcu_package_decoy_is_ignored() {
        let root = fresh_root("decoy");
        fs::create_dir_all(root.join("mcu")).unwrap();
        write_new(
            &root.join("mcu").join(RELEASE_FILE),
            b"<Package><PackDescription Release=\"DB.9.9.9\"/></Package>",
        );
        write_release_xml(&root, "DB.6.0.181");
        assert_eq!(read(&root).unwrap().release(), "DB.6.0.181");
    }

    #[test]
    fn cache_restores_root_for_release() {
        let root = fresh_root("cache");
        write_release_xml(&root, "DB.6.0.181");
        let cache = fresh_root("cache-file").join("mcuindex.json");
        let first = crate::load_with_cache(&root, &cache).expect("first load");
        assert_eq!(first.release().unwrap().release(), "DB.6.0.181");
        rewrite_release_xml(&root, "DB.6.0.182");
        let second = crate::load_with_cache(&root, &cache).expect("second load");
        assert_eq!(second.release().unwrap().release(), "DB.6.0.182");
    }

    #[test]
    fn parent_dir_in_root_is_rejected() {
        let root = fresh_root("parentdir");
        let escaped = root.join("..").join("db");
        let error = validate_root_path(&escaped).unwrap_err();
        assert!(matches!(error, ReleaseError::RootUnavailable { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_disk_root_is_accepted() {
        let root = fresh_root("verbatim");
        write_release_xml(&root, "DB.6.0.181");
        let canonical = fs::canonicalize(&root).unwrap();
        assert_eq!(validate_root_path(&canonical).unwrap(), ());
        let db = crate::load(&canonical).expect("load verbatim root");
        assert_eq!(db.release().unwrap().release(), "DB.6.0.181");
    }

    #[cfg(windows)]
    #[test]
    fn unc_and_device_roots_are_rejected() {
        for path in [r"\\server\share\db", r"\\.\C:\db"] {
            let error = validate_root_path(Path::new(path)).unwrap_err();
            assert!(
                matches!(error, ReleaseError::RootUnavailable { .. }),
                "{path}: {error:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn junction_in_ancestor_is_rejected() {
        let base = fresh_root("junction-ancestor");
        let target = base.join("target");
        fs::create_dir_all(target.join("sub")).unwrap();
        write_release_xml(&target.join("sub"), "DB.6.0.181");
        let link = base.join("link");
        make_junction(&link, &target);
        let error = read(&link.join("sub")).unwrap_err();
        assert!(matches!(error, ReleaseError::SymlinkOrReparse { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn junction_root_is_rejected() {
        let base = fresh_root("junction-root");
        let target = base.join("target");
        fs::create_dir_all(&target).unwrap();
        write_release_xml(&target, "DB.6.0.181");
        let link = base.join("link");
        make_junction(&link, &target);
        let error = read(&link).unwrap_err();
        assert!(matches!(error, ReleaseError::SymlinkOrReparse { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn junction_candidate_at_fixture_entry_is_rejected_without_side_effect() {
        let base = fresh_root("fixture-candidate-base");
        let target = fresh_root("fixture-candidate-target");
        let link = base.join("link");
        make_junction(&link, &target);
        let before = fs::read_dir(&target).unwrap().count();
        let error = try_fresh_root_in(&link, "candidate").unwrap_err();
        assert!(
            error.contains("link") || error.contains("reparse"),
            "unexpected fixture-entry error: {error}"
        );
        assert_eq!(fs::read_dir(&target).unwrap().count(), before);
    }

    #[cfg(windows)]
    #[test]
    fn file_symlink_is_rejected() {
        let root = fresh_root("file-symlink");
        let target = fresh_root("file-symlink-target");
        write_release_xml(&target, "DB.6.0.181");
        let link = root.join(RELEASE_FILE);
        if let Err(error) =
            std::os::windows::fs::symlink_file(target.join(RELEASE_FILE), &link)
        {
            eprintln!("skip file symlink test: cannot create symlink: {error}");
            return;
        }
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::SymlinkOrReparse { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn file_symlink_is_rejected() {
        let root = fresh_root("file-symlink");
        let target = fresh_root("file-symlink-target");
        write_release_xml(&target, "DB.6.0.181");
        std::os::unix::fs::symlink(target.join(RELEASE_FILE), root.join(RELEASE_FILE))
            .expect("create symlink");
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::SymlinkOrReparse { .. }));
    }

    #[test]
    fn xml_1_1_declaration_is_rejected() {
        let root = write_declaration_case("xml11", "<?xml version=\"1.1\"?>");
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

    #[test]
    fn missing_version_is_rejected() {
        let root = write_declaration_case("noversion", "<?xml encoding=\"UTF-8\"?>");
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

    #[test]
    fn encoding_before_version_is_rejected() {
        let root =
            write_declaration_case("order", "<?xml encoding=\"UTF-8\" version=\"1.0\"?>");
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

    #[test]
    fn unknown_declaration_attribute_is_rejected() {
        let root =
            write_declaration_case("unknown-attr", "<?xml version=\"1.0\" foo=\"x\"?>");
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

    #[test]
    fn duplicate_encoding_is_rejected() {
        let root = write_declaration_case(
            "duplicate-encoding",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" encoding=\"ISO-8859-1\"?>",
        );
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

    #[test]
    fn invalid_standalone_is_rejected() {
        let root = write_declaration_case(
            "standalone",
            "<?xml version=\"1.0\" standalone=\"maybe\"?>",
        );
        let error = read(&root).unwrap_err();
        assert!(matches!(error, ReleaseError::Xml { .. }));
    }

}
