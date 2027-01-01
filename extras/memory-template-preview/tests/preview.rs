#![cfg(feature = "render")]
use memory_template_preview::{render, Error, MAX_ALIASES, MAX_JSON, MAX_OUTPUT, MAX_SOURCE};

#[test]
fn neutral_utf8_data_list_conditional_and_include() {
    let set = [("digest", "<#if enabled><#list flowers as flower><#include \"label.ftl\"></#list><#else>休息</#if>"), ("label.ftl", "(${flower.name})")];
    let data = r#"{"enabled":true,"flowers":[{"name":"兰"},{"name":"Viola"}]}"#;
    assert_eq!(render("digest", &set, data).unwrap(), "(兰)(Viola)");
    assert_eq!(
        render("digest", &set, r#"{"enabled":false}"#).unwrap(),
        "休息"
    );
    assert_eq!(
        render("digest", &[set[1], set[0]], data).unwrap(),
        "(兰)(Viola)"
    );
}

#[test]
fn aliases_do_not_survive_success_or_error() {
    let top = ("p", "<#include \"alias\">");
    assert_eq!(
        render("p", &[top, ("alias", "first")], "{}").unwrap(),
        "first"
    );
    assert_eq!(
        render("p", &[top], "{}"),
        Err(Error::Missing("alias".into()))
    );
    assert_eq!(
        render("p", &[top, ("alias", "replacement")], "{}").unwrap(),
        "replacement"
    );
    assert_eq!(
        render("alias", &[], "{}"),
        Err(Error::Missing("alias".into()))
    );
}

#[test]
fn simultaneous_renders_only_see_their_own_bundle() {
    std::thread::scope(|scope| {
        let jobs: Vec<_> = ["茉莉", "violet", "rosa", "lily"]
            .map(|word| {
                scope.spawn(move || {
                    let set = [("p", "<#include 'share'>"), ("share", word)];
                    assert_eq!(render("p", &set, "{}").unwrap(), word);
                })
            })
            .into_iter()
            .collect();
        for job in jobs {
            job.join().unwrap();
        }
    });
}

#[test]
fn structured_parse_error_even_for_unused_source() {
    let set = [("leaf", "<#if awake>open"), ("book", "ok")];
    assert!(
        matches!(render("book", &set, "{}"), Err(Error::Syntax { name, line, column, .. }) if name == "leaf" && line > 0 && column > 0)
    );
}

#[test]
fn entry_missing_and_no_disk_fallback() {
    assert_eq!(
        render("missing", &[("present", "okay")], "{}"),
        Err(Error::Missing("missing".into()))
    );
    // Cargo.toml exists in this package's current directory, not in this bundle.
    assert_eq!(
        render("entry", &[("entry", "<#include 'Cargo.toml'>")], "{}"),
        Err(Error::Missing("Cargo.toml".into()))
    );
    for name in [
        "https://example.invalid/x",
        "/outside",
        "sub/leaf",
        "../outside",
        "a\\b",
    ] {
        let body = format!("<#include '{name}'>");
        assert!(render("entry", &[("entry", &body)], "{}").is_err());
    }
}

#[test]
fn no_locale_alias_and_no_silent_missing() {
    let set = [
        ("index", "<#include 'note'>"),
        ("note", "explicit"),
        ("note_en_US", "not selected"),
    ];
    assert_eq!(render("index", &set, "{}").unwrap(), "explicit");
    assert!(matches!(
        render(
            "index",
            &[("index", "<#include 'absent' ignore_missing=true>")],
            "{}"
        ),
        Err(Error::Unsupported { .. })
    ));
}

#[test]
fn rejected_profile_features_never_produce_partial_success() {
    for s in [
        "prefix${.now}",
        "<#include filename>",
        "<#setting output_encoding='UTF-8'>x",
        "${msg?upper_case}",
        "<#macro say>text</#macro>",
        "<#ftl>text",
    ] {
        assert!(
            matches!(
                render("t", &[("t", s)], "{}"),
                Err(Error::Unsupported { .. })
            ),
            "{s}"
        );
    }
    assert!(matches!(
        render("t", &[("t", "prefix${absent}")], "{}"),
        Err(Error::Evaluation(_))
    ));
    assert!(matches!(
        render(
            "a",
            &[("a", "<#include 'b'>"), ("b", "<#include 'a'>")],
            "{}"
        ),
        Err(Error::Cycle(_))
    ));
}

#[test]
fn input_limits_duplicates_invalid_json_and_root() {
    assert_eq!(
        render("t", &[("t", &"λ".repeat(MAX_SOURCE / 2))], "{}"),
        Err(Error::Limit("source bytes"))
    );
    assert_eq!(
        render("t", &[("t", "x")], &" ".repeat(MAX_JSON + 1)),
        Err(Error::Limit("JSON bytes"))
    );
    assert_eq!(
        render("t", &vec![("t", "x"); MAX_ALIASES + 1], "{}"),
        Err(Error::Limit("aliases"))
    );
    assert_eq!(
        render("t", &[("t", ""), ("t", "x")], "{}"),
        Err(Error::Duplicate("t".into()))
    );
    for bad in ["[]", "{oops", "false", "null"] {
        assert!(matches!(
            render("t", &[("t", "")], bad),
            Err(Error::Data(_))
        ));
    }
}

#[test]
fn returned_output_has_a_byte_limit() {
    let source = "${label}".repeat(8);
    let exact = "r".repeat(MAX_OUTPUT / 8);
    let data = serde_json::json!({"label": exact});
    assert_eq!(
        render("t", &[("t", &source)], &data.to_string())
            .unwrap()
            .len(),
        MAX_OUTPUT
    );
    assert_eq!(
        render("t", &[("t", &format!("{source}é"))], &data.to_string()),
        Err(Error::Limit("output bytes"))
    );
}

#[test]
fn expanded_element_budget_is_checked_before_evaluation() {
    let w = serde_json::json!({"rows": vec![0;128]});
    let body = "<#list rows as outer><#list rows as inner>x</#list></#list>";
    assert_eq!(
        render("t", &[("t", body)], &w.to_string()),
        Err(Error::Limit("expanded elements"))
    );
}
