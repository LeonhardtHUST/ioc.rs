//! 生产只读 DB 装配（ARCH §10.10.6，决策⑤）。
//!
//! 本模块只做三件事，全部在 **`ioc-cli`** 侧完成，不把「隐式装载」塞进
//! [`ioc_service::Services::offline`]（它保持「纯离线空索引」语义不变）：
//!
//! 缓存目录若落在 DB 根内（把 `LOCALAPPDATA` 指向真实 DB 的人为配置），本模块
//! **直接关闭缓存**（退回无缓存 `load`），避免向真实 DB 写文件。

use ioc_service::DbIndex;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// 显式 DB 根的环境变量名（优先级最高）。
pub const DB_ROOT_ENV: &str = "IOCRS_DB_ROOT";

/// 缓存相对用户缓存根的目录名（`<user-cache>/iocrs/db-cache`）。
const CACHE_OWNER_DIR: &str = "iocrs";
const CACHE_SUBDIR: &str = "db-cache";

/// 根来源（披露用；不参与判定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootSource {
    /// `IOCRS_DB_ROOT` 显式给出。
    Env,
    /// 标准安装探测命中。
    Install,
}

impl RootSource {
    pub fn as_str(self) -> &'static str {
        match self {
            RootSource::Env => "env",
            RootSource::Install => "install",
        }
    }
}

/// 缓存状态（披露用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheState {
    /// 未尝试装载（无根 / 装载前失败）。
    Unused,
    /// 本次从缓存重建（指纹命中的 `load_with_cache`）。
    Hit,
    /// 本次做了全量扫描并写回缓存。
    Miss,
    /// 用户缓存不可用或落在 DB 根内：只装载、不写缓存。
    Disabled,
}

impl CacheState {
    pub fn as_str(self) -> &'static str {
        match self {
            CacheState::Unused => "unused",
            CacheState::Hit => "hit",
            CacheState::Miss => "miss",
            CacheState::Disabled => "disabled",
        }
    }
}

/// 装配输入（从进程环境解析；单测可直接构造，避免改全局环境变量）。
#[derive(Debug, Clone, Default)]
pub struct DbCandidates {
    /// `IOCRS_DB_ROOT`（已去空白；空串视为未设置）。
    pub explicit: Option<PathBuf>,
    /// 安装探测候选根（顺序即优先级）。
    pub installed: Vec<PathBuf>,
    /// 用户缓存根（`%LOCALAPPDATA%` / `XDG_CACHE_HOME` / `~/.cache`）；`None` 表示不可用。
    pub cache_dir: Option<PathBuf>,
}

impl DbCandidates {
    /// 从真实进程环境解析。
    pub fn from_process_env() -> DbCandidates {
        DbCandidates {
            explicit: non_empty_var(DB_ROOT_ENV).map(PathBuf::from),
            installed: Vec::new(),
            cache_dir: user_cache_dir(
                std::env::var_os("LOCALAPPDATA"),
                std::env::var_os("XDG_CACHE_HOME"),
                std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")),
            ),
        }
    }
}

fn non_empty_var(key: &str) -> Option<OsString> {
    std::env::var_os(key).filter(|value| !value.to_string_lossy().trim().is_empty())
}

/// 安装探测：返回第一个「`db/mcu/` 是目录」的候选根。
pub fn probe_install(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|root| root.join("mcu").is_dir())
        .cloned()
}

/// 用户专用缓存根：`<base>/iocrs/db-cache`。
///
/// 只接受**绝对路径**的 base：相对路径（含空串）会让缓存落到当前工作目录，
/// 违反「不写工作树」，一律判为不可用。
pub fn user_cache_dir(
    local_app_data: Option<OsString>,
    xdg_cache_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    let base = [local_app_data, xdg_cache_home].into_iter().flatten().find_map(|value| {
        let path = PathBuf::from(value);
        path.is_absolute().then_some(path)
    });
    let base = match base {
        Some(path) => path,
        None => {
            let home = PathBuf::from(home?);
            if !home.is_absolute() {
                return None;
            }
            home.join(".cache")
        }
    };
    Some(base.join(CACHE_OWNER_DIR).join(CACHE_SUBDIR))
}

/// 每个 DB 根一份缓存文件：`db-<fnv1a64>.json`。
///
/// 指纹校验在 [`ioc_service::load_db_with_cache`] 内部完成；这里只负责让不同根
/// 不共用同一份缓存文件（共用也不会串库，但会造成无谓重建）。
pub fn cache_file(cache_dir: &Path, root: &Path) -> PathBuf {
    let normalized = root
        .to_string_lossy()
        .replace('\\', "/")
        .to_lowercase();
    cache_dir.join(format!("db-{:016x}.json", fnv1a64(normalized.as_bytes())))
}

/// FNV-1a 64 位（纯 std，确定性；用于缓存文件名，不承担安全职责）。
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 词法「是否位于根内」判定（逐段比较，不做字符串前缀）。
fn is_within(path: &Path, root: &Path) -> bool {
    let mut it = path.components();
    for expected in root.components() {
        match it.next() {
            Some(actual) if actual == expected => {}
            _ => return false,
        }
    }
    true
}

/// 一次装配的结论（DB 索引 + 可供 stderr / boot step 的披露）。
///
/// 除 `db` / `loaded` / `summary` 外，其余字段是给测试与 QA 证据用的结构化观测
/// （装配点本身只打印 `summary`），因此二进制构建里它们是 `dead_code`。
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct DbAssembly {
    /// 装载出的只读索引；未装载时为空索引（`Services::new` 直接接它）。
    pub db: DbIndex,
    /// 实际尝试的 DB 根（无根时为 `None`）。
    pub root: Option<PathBuf>,
    pub source: Option<RootSource>,
    /// **只有** `mcu_count() > 0` 才算 loaded；空索引不冒充成功。
    pub loaded: bool,
    pub mcus: usize,
    pub cache: CacheState,
    pub cache_path: Option<PathBuf>,
    pub load_micros: u128,
    pub fingerprint_micros: u128,
    /// 单行摘要（loaded ⇒ `DB loaded: ...`；否则 `DB NOT RUN: ...`）。
    pub summary: String,
}

impl DbAssembly {
    fn not_run(root: Option<PathBuf>, source: Option<RootSource>, reason: String) -> DbAssembly {
        DbAssembly {
            db: DbIndex::default(),
            root,
            source,
            loaded: false,
            mcus: 0,
            cache: CacheState::Unused,
            cache_path: None,
            load_micros: 0,
            fingerprint_micros: 0,
            summary: format!("DB NOT RUN: {reason}"),
        }
    }
}

/// 按进程环境装配一次只读 DB。
pub fn assemble() -> DbAssembly {
    assemble_with(&DbCandidates::from_process_env())
}

/// 装配主逻辑（显式候选，便于单测复现全部失败类别）。
pub fn assemble_with(candidates: &DbCandidates) -> DbAssembly {
    let mut root = candidates.explicit.clone();
    let mut source = root.as_ref().map(|_| RootSource::Env);
    if root.is_none() {
        root = probe_install(&candidates.installed);
        source = root.as_ref().map(|_| RootSource::Install);
    }
    let Some(root) = root else {
        return DbAssembly::not_run(
            None,
            None,
            format!(
                "未找到 CubeMX DB（{DB_ROOT_ENV} 未设置；安装探测未命中：{}）",
                describe_candidates(&candidates.installed)
            ),
        );
    };
    let source = source.unwrap_or(RootSource::Install);

    // 缓存路径必须落在用户缓存根内，且不得落在 DB 根内（防止向真实 DB 写文件）。
    let cache_path = candidates.cache_dir.as_ref().and_then(|dir| {
        let file = cache_file(dir, &root);
        (!is_within(&file, &root)).then_some(file)
    });

    let loaded = match &cache_path {
        Some(path) => ioc_service::load_db_with_cache(&root, path),
        None => ioc_service::load_db(&root),
    };
    match loaded {
        Ok(db) if db.mcu_count() > 0 => {
            let cache = if cache_path.is_none() {
                CacheState::Disabled
            } else if db.is_cached() {
                CacheState::Hit
            } else {
                CacheState::Miss
            };
            DbAssembly {
                mcus: db.mcu_count(),
                load_micros: db.load_micros(),
                fingerprint_micros: db.fingerprint_micros(),
                cache,
                cache_path,
                root: Some(root.clone()),
                source: Some(source),
                loaded: true,
                summary: format!(
                    "DB loaded: root={} source={} mcus={} cache={} load_us={} fingerprint_us={}",
                    root.display(),
                    source.as_str(),
                    db.mcu_count(),
                    cache.as_str(),
                    db.load_micros(),
                    db.fingerprint_micros()
                ),
                db,
            }
        }
        Ok(db) => DbAssembly::not_run(
            Some(root.clone()),
            Some(source),
            format!(
                "{} 已装载但 MCU 索引为空（{} 个），DB 相关判定降级为 NOT RUN（空库不等于通过）",
                root.display(),
                db.mcu_count()
            ),
        ),
        Err(error) => DbAssembly::not_run(
            Some(root.clone()),
            Some(source),
            format!("装载失败（{}）：{error}", root.display()),
        ),
    }
}

fn describe_candidates(candidates: &[PathBuf]) -> String {
    if candidates.is_empty() {
        return "<无候选>".to_string();
    }
    candidates
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    // Fresh test-owned directory: do not write into the checkout or erase prior evidence.
    fn case_dir(tag: &str) -> PathBuf {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("ioc-db-{tag}-{}-{now}-{seq}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        path
    }

    fn make_db(root: &Path, mcus: &[&str]) {
        for sub in ["mcu/IP", "mcu/config", "plugins/clock"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        for mcu in mcus {
            std::fs::write(root.join("mcu").join(format!("{mcu}.xml")), b"<Mcu/>").unwrap();
        }
    }

    #[test]
    fn install_probe_requires_mcu_dir() {
        let base = case_dir("probe");
        let empty = base.join("empty-db");
        std::fs::create_dir_all(empty.join("plugins")).unwrap();
        let real = base.join("real-db");
        make_db(&real, &["QA_MCU"]);
        assert_eq!(
            probe_install(&[empty, real.clone()]),
            Some(real),
            "空 db 目录（无 mcu/）不算安装"
        );
        assert_eq!(probe_install(&[]), None);
        assert_eq!(probe_install(&[base.join("missing")]), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn explicit_root_wins_over_installation_probe() {
        let base = case_dir("explicit");
        let installed = base.join("installed");
        make_db(&installed, &["INSTALLED"]);
        let explicit = base.join("explicit");
        make_db(&explicit, &["EXPLICIT"]);
        let assembly = assemble_with(&DbCandidates {
            explicit: Some(explicit.clone()),
            installed: vec![installed],
            cache_dir: Some(base.join("cache")),
        });
        assert!(assembly.loaded);
        assert_eq!(assembly.root.as_deref(), Some(explicit.as_path()));
        assert_eq!(assembly.source, Some(RootSource::Env));
        assert!(assembly.db.mcu("EXPLICIT").is_some());
        assert!(assembly.cache_path.is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn installation_probe_loads_real_db_and_reports_source() {
        let base = case_dir("install");
        let installed = base.join("cube-db");
        make_db(&installed, &["QA_MCU"]);
        let assembly = assemble_with(&DbCandidates {
            explicit: None,
            installed: vec![installed.join("missing"), installed.clone()],
            cache_dir: Some(base.join("cache")),
        });
        assert!(assembly.loaded);
        assert_eq!(assembly.source, Some(RootSource::Install));
        assert_eq!(assembly.mcus, 1);
        assert!(assembly.summary.contains("cache=miss"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn fingerprint_mismatch_rebuilds_instead_of_reusing_stale_index() {
        let base = case_dir("fingerprint");
        let db_root = base.join("db");
        make_db(&db_root, &["QA_MCU"]);
        let candidates = DbCandidates {
            explicit: Some(db_root.clone()),
            installed: Vec::new(),
            cache_dir: Some(base.join("cache")),
        };
        let first = assemble_with(&candidates);
        assert!(first.loaded);
        assert_eq!(first.cache, CacheState::Miss);
        assert_eq!(first.mcus, 1);
        let cache_path = first.cache_path.clone().expect("缓存路径");
        assert!(cache_path.is_file(), "首次装配应写回用户缓存");
        assert!(!is_within(&cache_path, &db_root), "缓存不得写进 DB 根");

        // 未变化 ⇒ 命中缓存。
        let second = assemble_with(&candidates);
        assert_eq!(second.cache, CacheState::Hit);

        // 新增一个 MCU XML（指纹变化）⇒ 必须重建并包含新条目。
        std::fs::write(db_root.join("mcu").join("QA_MCU2.xml"), b"<Mcu/>").unwrap();
        let third = assemble_with(&candidates);
        assert_eq!(third.cache, CacheState::Miss, "指纹不等必须重建");
        assert_eq!(third.mcus, 2);
        assert!(third.db.mcu("QA_MCU2").is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_explicit_root_is_not_run_with_empty_index() {
        let base = case_dir("missing");
        let assembly = assemble_with(&DbCandidates {
            explicit: Some(base.join("does-not-exist")),
            installed: Vec::new(),
            cache_dir: Some(base.join("cache")),
        });
        assert!(!assembly.loaded);
        assert_eq!(assembly.mcus, 0);
        assert!(assembly.summary.starts_with("DB NOT RUN:"));
        assert!(assembly.summary.contains("装载失败"));
        assert!(assembly.db.mcu_count() == 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn db_without_mcus_is_not_run_not_loaded() {
        let base = case_dir("no-mcus");
        let db_root = base.join("db");
        for sub in ["mcu/IP", "mcu/config", "plugins/clock"] {
            std::fs::create_dir_all(db_root.join(sub)).unwrap();
        }
        let assembly = assemble_with(&DbCandidates {
            explicit: Some(db_root),
            installed: Vec::new(),
            cache_dir: Some(base.join("cache")),
        });
        assert!(!assembly.loaded, "空索引不得冒充 loaded");
        assert!(assembly.summary.contains("NOT RUN"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cache_inside_db_root_is_disabled() {
        let base = case_dir("cache-inside");
        let db_root = base.join("db");
        make_db(&db_root, &["QA_MCU"]);
        let assembly = assemble_with(&DbCandidates {
            explicit: Some(db_root.clone()),
            installed: Vec::new(),
            // 人为把用户缓存指进 DB 根：必须关闭缓存，而不是写入真实 DB。
            cache_dir: Some(db_root.join("cache")),
        });
        assert!(assembly.loaded);
        assert_eq!(assembly.cache, CacheState::Disabled);
        assert!(assembly.cache_path.is_none());
        assert!(
            !db_root.join("cache").exists(),
            "不得向 DB 根写任何缓存文件"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn user_cache_dir_only_accepts_absolute_bases() {
        let none = user_cache_dir(None, None, None);
        assert!(none.is_none());
        let relative = user_cache_dir(Some(OsString::from("relative/path")), None, None);
        assert!(relative.is_none(), "相对 base 会写工作树，必须拒绝");
        let home = std::env::temp_dir().join("qa");
        let from_local = user_cache_dir(
            Some(home.join("AppData/Local").into_os_string()),
            None,
            None,
        )
        .unwrap();
        assert!(from_local.ends_with(Path::new("iocrs").join("db-cache")));
        let from_home = user_cache_dir(None, None, Some(home.clone().into_os_string())).unwrap();
        assert_eq!(
            from_home,
            home.join(".cache").join("iocrs").join("db-cache")
        );
    }

    #[test]
    fn cache_file_is_stable_and_per_root() {
        let dir = Path::new(r"D:\cache");
        let a = cache_file(dir, Path::new(r"C:\ST\STM32CubeMX\db"));
        let b = cache_file(dir, Path::new(r"C:\ST\STM32CubeMX\db"));
        let c = cache_file(dir, Path::new(r"D:\other\db"));
        let d = cache_file(dir, Path::new(r"c:/st/stm32cubemx/db"));
        assert_eq!(a, b, "同一根两次装配必须用同一缓存文件");
        assert_eq!(a, d, "分隔符/大小写不同的同一根应共用缓存");
        assert_ne!(a, c, "不同根不得共用缓存文件");
        assert!(a.starts_with(dir));
    }
}
