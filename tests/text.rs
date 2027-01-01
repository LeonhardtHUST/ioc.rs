use ioc_text::{Document, Problem, MAX_BYTES, MAX_RECORDS};

#[test]
fn original_is_exact_and_read_resolves_last() {
    let b=b"\xef\xbb\xbf! comment\\\r\na : first\r\nk=one\\\r\n  two\r\ra=last";
    let d=Document::parse(b).unwrap();
    assert!(d.has_bom());
    assert_eq!(d.original(), b);
    assert_eq!(d.get("k"),Some("onetwo"));
    assert_eq!(d.get("a"),Some("last"));
    assert_eq!(d.duplicate_keys().collect::<Vec<_>>(), vec!["a"]);
    assert_eq!(d.with_value("a","x"),Err(Problem::DuplicateKey));
}

#[test]
fn unicode_and_separators_roundtrip() {
    let d=Document::parse(b"key\\:a=\\uD83D\\uDE03\n").unwrap();
    assert_eq!(d.get("key:a"),Some("😃"));
    let edited=d.with_value("new key","  宽\n😃\\").unwrap();
    assert_eq!(Document::parse(&edited).unwrap().get("new key"),Some("  宽\n😃\\"));
    for b in [br"e=\uDC00".as_slice(),br"e=\uD800",br"e=\uzzzz",br"e=\u12"] {
        assert!(matches!(Document::parse(b), Err(Problem::BadEscape(1))));
    }
}

#[test]
fn edit_does_not_consume_other_lines() {
    let d=Document::parse(b"!a\rkey   : o\\\n  ld\r\n#b\r").unwrap();
    assert_eq!(d.with_value("key","new").unwrap(), b"!a\rkey=new\r\n#b\r");
    assert_eq!(d.with_value("key","old").unwrap(), d.original());
}
#[test]
fn bounded_invalid_inputs() {
    assert!(matches!(Document::parse(&[0xff]),Err(Problem::InvalidUtf8)));
    assert!(matches!(Document::parse(b"a=\0"),Err(Problem::Nul)));
    assert!(matches!(Document::parse(b"a=\\"),Err(Problem::TruncatedContinuation(1))));
    assert!(matches!(Document::parse(&vec![b'x';MAX_BYTES+1]),Err(Problem::TooLarge)));
    assert!(matches!(Document::parse(&b"x\n".repeat(MAX_RECORDS+1)),Err(Problem::TooManyRecords)));
}
