//! 三档判据 —— 复用 `ioc_core::Severity`（B3 起单一类型，避免两套漂移）。
//!
//! B2 曾在此定义独立 `Severity`；B3 契约层（`ioc-core::contract::RuleMeta.level`）
//! 也需要同一类型，故收敛到 `ioc-core`，本模块只做 re-export，保持
//! `crate::severity::Severity` 的既有调用点不变。
//!

pub use ioc_core::Severity;

/// 是否阻断（`error` 阻断 / `warn` 不阻断 / `info` 仅披露）。
pub fn is_blocking(severity: Severity) -> bool {
    severity.blocks()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_tiers_have_distinct_blocking_behaviour() {
        assert!(Severity::Error.blocks());
        assert!(!Severity::Warn.blocks());
        assert!(!Severity::Info.blocks());
        assert!(is_blocking(Severity::Error));
    }

    #[test]
    fn level_strings_roundtrip() {
        for level in ["error", "warn", "info"] {
            assert_eq!(Severity::from_level(level).as_str(), level);
        }
        assert_eq!(Severity::from_level("warning"), Severity::Warn);
        assert_eq!(Severity::from_level("internal"), Severity::Info);
    }
}
