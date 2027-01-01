//! `ioc-core` —— `.ioc` 文本模型（B1 / R1，G1 门禁）。
//!
//! - 键按 **UTF-16 code unit** 升序（Java `String.compareTo`），手写 [`utf16_cmp`]；
//! - 键转义**所有**空格，值只转义**前导**空格；`\ = : # !` 转义；
//! - 非 ASCII → `\uXXXX`（小写 4 位，星平面按 surrogate 对输出两个 `\uXXXX`）；
//! - 行尾 CRLF，头部只有一行固定注释 `#ioc.rs properties`。
//!
//! 两条解析器严格分离（D1 / N2）：[`props`] 是 strict（完整 Properties、续行、
//! `=`/`:`/空白均可作分隔符），[`fast`] 是 `split("=",1)`（生成路径专用，无续行、
//! 键 `strip`）。二者不共用逻辑行与分隔符扫描的中间表示。
//!
//! 写出有两条路径：
//! - [`IocFile::to_bytes`]: re-encode semantic properties in source order;
//!   not a byte-preserving copy of arbitrary hand-edited documents.
//! - [`IocFile::to_bytes_sorted`]：按 [`utf16_cmp`] 重排写出，复刻
//!   `SortedProperties` 的规范化落盘语义（`props.dumps` 等价）。

pub mod bytes;
pub mod contract;
pub mod envelope;
pub mod escape;
pub mod fast;
pub mod guard;
pub mod keyorder;
pub mod params;
pub mod props;
pub mod sha256;

use indexmap::IndexMap;
use std::cmp::Ordering;
use thiserror::Error;

/// CubeMX 固定注释头（不含 `#`）。
pub const COMMENT: &str = "ioc.rs properties";

/// 三档判据（`ioc-check` 与 B3 契约层**共用同一类型**，避免两套 `Severity` 漂移）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Severity {
    #[default]
    Info,
    Warn,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warn => "warn",
            Severity::Info => "info",
        }
    }

    /// 是否阻断（`ok=false` / 退出码 1）。只有 `Error` 阻断。
    pub fn blocks(self) -> bool {
        matches!(self, Severity::Error)
    }

    pub fn from_level(level: &str) -> Severity {
        match level.trim().to_lowercase().as_str() {
            "error" => Severity::Error,
            "warn" | "warning" => Severity::Warn,
            _ => Severity::Info,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 行尾风格。读入时保真，写出时按它补行尾。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Eol {
    #[default]
    Crlf,
    Lf,
}

impl Eol {
    /// 返回该行尾风格对应的字节序列。
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Eol::Crlf => b"\r\n",
            Eol::Lf => b"\n",
        }
    }
}

/// 解析器选择。strict 与 fast 行为不同，禁止合并（N2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Parser {
    #[default]
    Strict,
    Fast,
}

/// `.ioc` 的内存模型。
///
/// `entries` 保存**未转义**的语义键与值，`IndexMap` 保插入序（D1）。
/// `header` / `order` / `bom` 是读入时保真所需的私有元数据：写出时按 `order`
/// Re-encoding rebuilds lines; use the retained input bytes for exact arbitrary text.
#[derive(Debug, Clone)]
pub struct IocFile {
    /// 语义键 → 语义值（均为未转义形态），保插入序。
    pub entries: IndexMap<String, String>,
    /// 固定注释头文本（不含 `#`）。
    pub comment: String,
    /// 读入时探测到的行尾风格。
    pub eol: Eol,
    pub(crate) header: Vec<String>,
    pub(crate) order: Vec<String>,
    pub(crate) bom: bool,
}

impl Default for IocFile {
    fn default() -> Self {
        IocFile {
            entries: IndexMap::new(),
            comment: COMMENT.to_string(),
            eol: Eol::Crlf,
            header: Vec::new(),
            order: Vec::new(),
            bom: false,
        }
    }
}

impl IocFile {
    /// 构造空文件（固定注释头 + CRLF）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 按字节解析 `.ioc`，`parser` 决定走 strict 还是 fast 路径。
    pub fn parse(input: &[u8], parser: Parser) -> Result<IocFile, CoreError> {
        match parser {
            Parser::Strict => props::parse_strict(input),
            Parser::Fast => fast::parse_fast(input),
        }
    }

    /// Re-encode in property order. Arbitrary comments, duplicate entries and
    /// hand-edited formatting are not a raw-byte representation.
    pub fn to_bytes(&self) -> Vec<u8> {
        let keys = self.effective_order();
        self.write_lines(&keys)
    }

    /// **规范化**序列化：按 UTF-16 code unit 升序重排（复刻 `props.dumps`）。
    pub fn to_bytes_sorted(&self) -> Vec<u8> {
        self.write_lines(&self.sorted_keys())
    }

    /// 返回按 [`utf16_cmp`] 升序排列的键集合。
    pub fn sorted_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.entries.keys().cloned().collect();
        keys.sort_by(|a, b| utf16_cmp(a, b));
        keys
    }

    /// 查询语义值。
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// 插入/覆盖一个键值对，同步维护读入序（重复键保留首次位置，与 `dict` 一致）。
    pub fn insert(&mut self, key: String, value: String) {
        if !self.entries.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.entries.insert(key, value);
    }

    /// 当前键序是否已满足 UTF-16 code unit 升序（CubeMX 收敛判据）。
    pub fn is_canonical_order(&self) -> bool {
        keyorder::is_utf16_sorted(&self.effective_order())
    }

    /// 读入序与 `entries` 对齐：先取仍存在的读入序键，再追加新键。
    fn effective_order(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::with_capacity(self.entries.len());
        for k in &self.order {
            if self.entries.contains_key(k) && !out.contains(k) {
                out.push(k.clone());
            }
        }
        for k in self.entries.keys() {
            if !out.contains(k) {
                out.push(k.clone());
            }
        }
        out
    }

    /// 逐行写出。绝不调用 `String::lines()`；行尾由 `Eol` 显式追加。
    fn write_lines(&self, keys: &[String]) -> Vec<u8> {
        let eol = self.eol.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(keys.len() * 48 + 64);
        if self.bom {
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        }
        if self.header.is_empty() {
            out.push(b'#');
            out.extend_from_slice(self.comment.as_bytes());
            out.extend_from_slice(eol);
        } else {
            for line in &self.header {
                out.extend_from_slice(line.as_bytes());
                out.extend_from_slice(eol);
            }
        }
        for key in keys {
            if let Some(value) = self.entries.get(key) {
                out.extend_from_slice(escape::escape_key(key).as_bytes());
                out.push(b'=');
                out.extend_from_slice(escape::escape_value(value).as_bytes());
                out.extend_from_slice(eol);
            }
        }
        out
    }
}

/// 自由函数入口（与 ARCH-FULL §2.1 的 `lib.rs` 签名一致）。
pub fn parse(input: &[u8], parser: Parser) -> Result<IocFile, CoreError> {
    IocFile::parse(input, parser)
}

/// 自由函数入口：`to_bytes` = 保序序列化。
pub fn to_bytes(file: &IocFile) -> Vec<u8> {
    file.to_bytes()
}

/// 手写 UTF-16 code unit 比较器（D1）。禁止用 `str::cmp` 或 `BTreeMap` 当写出序。
pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
    keyorder::utf16_cmp(a, b)
}

/// 键转义：所有空格 → `\ `。
pub fn escape_key(key: &str) -> String {
    escape::escape_key(key)
}

/// 值转义：仅前导空格 → `\ `。
pub fn escape_value(value: &str) -> String {
    escape::escape_value(value)
}

/// 反转义（strict 路径，含 surrogate 对合并）。
pub fn unescape(s: &str) -> Result<String, CoreError> {
    escape::unescape(s)
}

/// S1/S2 路径沙箱谓词（B1 实现，B5 接入写工具）。
pub fn guard_path(path: &std::path::Path) -> Result<std::path::PathBuf, CoreError> {
    guard::guard_path(path)
}

pub use contract::{
    About, Code, CodeMeta, ProjectionDetailCode, RuleMeta, code, code_meta, core_rules, rule, rules,
};
pub use envelope::{
    Artifacts, DISCLOSURE_STEM, Envelope, Issue, Judgement, Receipt, Tool, derive_judgement,
};
pub use params::ParameterIndex;

/// `ioc-core` 的统一错误类型。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid UTF-8 in .ioc: {0}")]
    InvalidUtf8(String),
    #[error("invalid \\uXXXX escape: {0}")]
    InvalidUnicodeEscape(String),
    #[error("unpaired UTF-16 surrogate: U+{0:04X}")]
    UnpairedSurrogate(u16),
    #[error("path forbidden: {0}")]
    PathForbidden(String),
    #[error("io error: {0}")]
    Io(String),
}
