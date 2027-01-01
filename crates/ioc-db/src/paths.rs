//! [`DbPaths`] 只持有一个不可变根并派生四类索引目录与 `compatibility.xml` 路径。
//! 它不读文件系统（除非显式调用完整性校验 [`DbPaths::require_mcu`] /
//! [`DbPaths::require_all`]），也不涉及缓存：`load_with_cache` 的缓存路径仍由
//! 调用方单独给出（ARCH §10.10.6 的缓存写用户目录属于装配决策）。
//!
//! **唯一默认根**：[`DEFAULT_DB_ROOT`] 只出现在 [`DbPaths::production`] 里，
//! 其它模块不得再写字面量。不引入全局根 / thread_local / 环境变量切根：
//! 同一进程可以同时持有不同根的两个 [`DbPaths`] 与两个 [`crate::DbIndex`]，
//! `build_model(&IocFile, &DbIndex)` 的 `db` 参数因此不会变成摆设。
//!
//! [`DbIndex`] 保存构造期的根（`load` / `load_with_cache` 重建都设置，
//! `DbIndex::default()` 为 `None`），[`DbPaths::from_db`] 是二者之间零猜测的桥。
//! `load` 对缺失子目录的容忍语义不变；完整性校验放在装配点显式调用。

use crate::{DbError, DbIndex};
use std::path::{Path, PathBuf};

/// 生产环境默认 DB 根的**唯一**字面量。
#[cfg(target_os = "linux")]
pub const DEFAULT_DB_ROOT: &str = "/opt/st/STM32CubeMX/db";
#[cfg(not(target_os = "linux"))]
pub const DEFAULT_DB_ROOT: &str = r"C:\ST\STM32CubeMX\db";

/// 不可变 DB 根 + 派生的五条只读路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbPaths {
    root: PathBuf,
}

impl DbPaths {
    /// 以调用方给出的根构造；不校验目录是否存在。
    pub fn from_root(root: impl Into<PathBuf>) -> DbPaths {
        DbPaths { root: root.into() }
    }

    /// 生产默认根（[`DEFAULT_DB_ROOT`]）。legacy 入口的兜底路径。
    pub fn production() -> DbPaths {
        DbPaths::from_root(DEFAULT_DB_ROOT)
    }

    /// 从 [`DbIndex`] 携带的根还原；索引没有根（如 [`DbIndex::default`]）时返回 `None`。
    pub fn from_db(db: &DbIndex) -> Option<DbPaths> {
        db.root().map(DbPaths::from_root)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `root/mcu`
    pub fn mcu_dir(&self) -> PathBuf {
        self.root.join("mcu")
    }

    /// `root/mcu/IP`（Modes XML）
    pub fn ip_dir(&self) -> PathBuf {
        self.mcu_dir().join("IP")
    }

    /// `root/mcu/config`（Configs XML）
    pub fn config_dir(&self) -> PathBuf {
        self.mcu_dir().join("config")
    }

    /// `root/plugins/clock`（Clock XML）
    pub fn clock_dir(&self) -> PathBuf {
        self.root.join("plugins").join("clock")
    }

    /// `root/mcu/compatibility.xml`
    pub fn compat_path(&self) -> PathBuf {
        self.mcu_dir().join("compatibility.xml")
    }

    /// 生产装配用的最小校验：`mcu/` 必须是目录。
    pub fn require_mcu(&self) -> Result<(), DbError> {
        require_dir(self.mcu_dir())
    }

    /// 生产装配用的完整校验：根与四个索引子目录都必须是目录。
    ///
    /// `mcu/compatibility.xml` 是可选文件（`load` 允许它缺席），不在此校验内。
    pub fn require_all(&self) -> Result<(), DbError> {
        if !self.root.is_dir() {
            return Err(DbError::MissingDir(self.root.display().to_string()));
        }
        for dir in [
            self.mcu_dir(),
            self.ip_dir(),
            self.config_dir(),
            self.clock_dir(),
        ] {
            require_dir(dir)?;
        }
        Ok(())
    }
}

fn require_dir(dir: PathBuf) -> Result<(), DbError> {
    if dir.is_dir() {
        Ok(())
    } else {
        Err(DbError::MissingDir(dir.display().to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_is_the_only_default_root_literal() {
        assert_eq!(DbPaths::production().root(), Path::new(DEFAULT_DB_ROOT));
        let paths = DbPaths::production();
        assert_eq!(paths.mcu_dir(), Path::new(DEFAULT_DB_ROOT).join("mcu"));
        assert_eq!(paths.ip_dir(), Path::new(DEFAULT_DB_ROOT).join("mcu/IP"));
        assert_eq!(
            paths.config_dir(),
            Path::new(DEFAULT_DB_ROOT).join("mcu/config")
        );
        assert_eq!(
            paths.clock_dir(),
            Path::new(DEFAULT_DB_ROOT).join("plugins/clock")
        );
        assert_eq!(
            paths.compat_path(),
            Path::new(DEFAULT_DB_ROOT).join("mcu/compatibility.xml")
        );
    }

    #[test]
    fn derived_paths_keep_the_given_root() {
        let paths = DbPaths::from_root(r"D:\tmp\db");
        assert_eq!(paths.mcu_dir(), Path::new(r"D:\tmp\db").join("mcu"));
        assert_eq!(paths.ip_dir(), Path::new(r"D:\tmp\db").join("mcu/IP"));
    }
}
