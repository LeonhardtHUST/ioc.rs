//! Java-style String ordering compares unsigned UTF-16 code units, not Unicode
//! scalar values, locale rules, serialized escape spelling or numeric substrings.
use std::cmp::Ordering;

pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}
pub fn sorted(keys: &[String]) -> Vec<String> {
    let mut out = keys.to_vec();
    out.sort_by(|a, b| utf16_cmp(a, b));
    out
}
pub fn is_utf16_sorted(keys: &[String]) -> bool {
    keys.windows(2)
        .all(|w| utf16_cmp(&w[0], &w[1]) != Ordering::Greater)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supplementary_starts_before_private_use_bmp() {
        assert_eq!(utf16_cmp("a\u{10000}", "a\u{e001}"), Ordering::Less);
        assert!("\u{10000}" > "\u{e001}");
    }
    #[test]
    fn common_prefix_orders_shorter_first() {
        assert_eq!(utf16_cmp("火", "火1"), Ordering::Less);
        assert_eq!(utf16_cmp("", ""), Ordering::Equal);
        assert_eq!(utf16_cmp("a20", "a3"), Ordering::Less);
    }
    #[test]
    fn sorting_is_nonmutating_keeps_multiplicity() {
        let a = ["b", "aa", "b", ""].map(String::from);
        assert!(!is_utf16_sorted(&a));
        assert_eq!(sorted(&a), ["", "aa", "b", "b"]);
        assert_eq!(a, ["b", "aa", "b", ""]);
    }
    #[test]
    fn equal_neighbors_empty_and_single_are_sorted() {
        assert!(is_utf16_sorted(&[]));
        assert!(is_utf16_sorted(&["a".into()]));
        assert!(is_utf16_sorted(&["b".into(), "b".into()]));
    }
}
