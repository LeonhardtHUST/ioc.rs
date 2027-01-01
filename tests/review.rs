use ioc_text::{
    Document,
    review::{self, Change, ReviewError},
};
fn doc(s: &[u8]) -> Document {
    Document::parse(s).unwrap()
}

#[test]
fn diff_distinguishes_absent_empty_and_sorts_unicode() {
    let x = doc(b"z=\na=1\nb=2");
    let y = doc(b"c=3\na=2\nb=2");
    assert_eq!(
        review::changes(&x, &y).unwrap(),
        vec![
            Change {
                key: "a",
                before: Some("1"),
                after: Some("2")
            },
            Change {
                key: "c",
                before: None,
                after: Some("3")
            },
            Change {
                key: "z",
                before: Some(""),
                after: None
            }
        ]
    );
}
#[test]
fn diff_ignores_layout_but_apply_keeps_layout() {
    let x = doc(b"! comment\r\nb = hi\ra : \\u0031");
    let y = doc(b"a=1\nb:hi\n");
    assert!(review::changes(&x, &y).unwrap().is_empty());
    assert_eq!(review::render(&x, &y).unwrap(), x.original());
}
#[test]
fn refuse_duplicate_documents_even_if_values_match() {
    let d = doc(b"x=a\nx:a");
    let z = doc(b"x=a");
    assert_eq!(review::changes(&d, &z), Err(ReviewError::Duplicate("base")));
    assert_eq!(
        review::render(&z, &d),
        Err(ReviewError::Duplicate("target"))
    );
    assert_eq!(review::check(&d, &z), Err(ReviewError::Duplicate("input")));
    assert_eq!(review::check(&z, &d), Err(ReviewError::Duplicate("rules")));
}
#[test]
fn multiline_deletion_edit_and_append_preserve_separators() {
    let x = doc(b"\xef\xbb\xbf# base\r\na=1\\\n 2\r# hold\nkeep : V\r\nold=1");
    let goal = doc(b"x=\na=b\nkeep=V");
    assert_eq!(
        review::render(&x, &goal).unwrap(),
        b"\xef\xbb\xbf# base\r\na=b\r# hold\nkeep : V\r\nx=\r\n"
    );
}
#[test]
fn utf8_bom_character_does_not_vanish_at_new_start() {
    let base = doc("x=1\n\u{feff}name=v".as_bytes());
    let goal = doc(br"\uFEFFname=v");
    let bytes = review::render(&base, &goal).unwrap();
    assert!(!doc(&bytes).has_bom());
    assert_eq!(doc(&bytes).get("\u{feff}name"), Some("v"));
}
#[test]
fn removing_every_property_keeps_bom_comments_and_blank_lines() {
    let x = doc(b"\xef\xbb\xbfdel=1\r\n#safe\r\na=2\r\n\r\n");
    assert_eq!(
        review::render(&x, &doc(b"")).unwrap(),
        b"\xef\xbb\xbf#safe\r\n\r\n"
    );
}
#[test]
fn base_bytes_and_edited_bytes_both_guarded() {
    let x = doc(b"k: A\n#note\n");
    let y = doc(b"k=B");
    let stale = doc(b"k: A\n#changed\n");
    assert_eq!(
        review::guarded_copy(&stale, &x, &y, false),
        Err(ReviewError::Stale)
    );
    let out = review::guarded_copy(&x, &x, &y, false).unwrap();
    assert_eq!(
        review::guarded_copy(&doc(&out), &x, &y, true).unwrap(),
        x.original()
    );
    assert_eq!(
        review::guarded_copy(&y, &x, &y, true),
        Err(ReviewError::Stale)
    );
}
#[test]
fn rules_check_missing_empty_range_and_fail_closed_on_bad_rules() {
    let x = doc(b"label=\nnum=0042\nval=Hi");
    let r = doc(b"label=present\nnum=uint:42:42\nval=eq:Hi\n");
    assert!(review::check(&x, &r).unwrap().is_empty());
    for (rule, expected) in [
        ("lost=present", "missing_key"),
        ("label=uint:0:99", "not_unsigned_decimal"),
        ("num=uint:2:7", "outside_range"),
        ("val=eq:hi", "different_value"),
    ] {
        assert_eq!(
            review::check(&x, &doc(rule.as_bytes())).unwrap()[0].code,
            expected
        );
    }
    for bad in [
        "lost=uint:2:1",
        "a=uint:1:-2",
        "a=uint:1:2:3",
        "a=uint:1:18446744073709551616",
        "a=maybe",
    ] {
        assert_eq!(
            review::check(&x, &doc(bad.as_bytes())),
            Err(ReviewError::InvalidRule)
        );
    }
    assert_eq!(review::check(&x, &doc(b"")), Err(ReviewError::NoRules));
}
#[test]
fn unsigned_is_ascii_and_u64_checked() {
    let r = doc(b"k=uint:0:18446744073709551615");
    for bad in ["-0", "+2", "４", "18446744073709551616"] {
        assert_eq!(
            review::check(&doc(format!("k={bad}").as_bytes()), &r).unwrap()[0].code,
            "not_unsigned_decimal"
        );
    }
    assert!(
        review::check(&doc(b"k=18446744073709551615"), &r)
            .unwrap()
            .is_empty()
    );
}
#[test]
fn generated_state_matrix_covers_insert_remove_modify_keep_and_exact_reverse() {
    // Four variants per side per key: absent, empty, escaped, non-ASCII.
    // Two keys => 256 independently specified base/goal pairs.
    let states = [None, Some(""), Some("a:b"), Some("雪")];
    for i in 0..16 {
        for j in 0..16 {
            let build = |n: usize| {
                let mut s = String::from("! independent fixture\r\n");
                for (key, idx) in [("x", n % 4), ("y", n / 4)] {
                    if let Some(v) = states[idx] {
                        s.push_str(&format!("{key}: {v}\r\n"));
                    }
                }
                doc(s.as_bytes())
            };
            let (base, goal) = (build(i), build(j));
            let bytes = review::guarded_copy(&base, &base, &goal, false).unwrap();
            let rendered = doc(&bytes);
            assert_eq!(
                (rendered.get("x"), rendered.get("y")),
                (states[j % 4], states[j / 4])
            );
            assert_eq!(
                review::guarded_copy(&rendered, &base, &goal, true).unwrap(),
                base.original()
            );
        }
    }
}
#[test]
fn expansion_limit_fails_before_output() {
    let x = doc(b"k=old");
    let mut target = String::from("k=");
    target.push_str(&"界".repeat(1_500_000));
    assert_eq!(
        review::render(&x, &doc(target.as_bytes())),
        Err(ReviewError::Size)
    );
}
