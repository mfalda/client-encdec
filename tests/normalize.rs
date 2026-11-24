//! Search normalisation: expected values are written by hand in tests/normalize_cases.json
//! and checked by this test and by tests/normalize.mjs (the JavaScript twin).
use client_encdec::normalize_search_core;

#[test]
fn normalize_matches_expected_cases() {
    let cases: Vec<(String, String)> =
        serde_json::from_str(include_str!("normalize_cases.json")).expect("valid JSON");
    assert!(cases.len() >= 10);
    for (input, expected) in &cases {
        assert_eq!(&normalize_search_core(input), expected, "input {:?}", input);
    }
}

#[test]
fn normalize_is_idempotent() {
    let cases: Vec<(String, String)> =
        serde_json::from_str(include_str!("normalize_cases.json")).unwrap();
    for (input, _) in &cases {
        let once = normalize_search_core(input);
        assert_eq!(normalize_search_core(&once), once, "input {:?}", input);
    }
}
