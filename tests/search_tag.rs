//! Search labels: reference values computed independently in Python (hmac/hashlib/unicodedata),
//! see tests/tag_vectors.json; the JavaScript twin is checked in tests/search_tag.mjs.
use client_encdec::{generate_dek_core, search_tag_core};

#[test]
fn matches_independent_reference_vectors() {
    let cases: Vec<(String, String, usize, String, usize, String)> =
        serde_json::from_str(include_str!("tag_vectors.json")).expect("valid JSON");
    assert!(cases.len() >= 8);
    for (key, term, pl, field, bits, expected) in &cases {
        assert_eq!(&search_tag_core(key, term, *pl, field, *bits).unwrap(), expected, "{term:?} {field} {bits}");
    }
}

#[test]
fn width_range_and_errors() {
    let k = generate_dek_core();
    for bits in 1..=32usize {
        let t = search_tag_core(&k, "Maria", 3, "f", bits).unwrap();
        assert_eq!(t.len(), bits.div_ceil(4));
        assert!(u64::from_str_radix(&t, 16).unwrap() < (1u64 << bits));
    }
    assert!(search_tag_core(&k, "Maria", 3, "f", 0).is_err());
    assert!(search_tag_core(&k, "Maria", 3, "f", 33).is_err());
    assert!(search_tag_core("zz", "Maria", 3, "f", 8).is_err());
    assert!(search_tag_core(&"00".repeat(16), "Maria", 3, "f", 8).is_err());
}

#[test]
fn normalisation_field_and_key_separation() {
    let k = generate_dek_core();
    let t = |term: &str, f: &str| search_tag_core(&k, term, 3, f, 32).unwrap();
    assert_eq!(t("María", "a"), t("maria", "a"));          // same normalised prefix
    assert_eq!(t("De Luca", "a"), t("Del Vecchio", "a"));   // prefix cut after normalisation
    assert_ne!(t("Maria", "a"), t("Maria", "b"));           // field separation
    assert_eq!(t("Maria", "a"), t("Marco", "a"));            // same 3-character prefix "mar"
    assert_ne!(t("Maria", "a"), t("Giulia", "a"));
    assert_ne!(t("Maria", "a"), search_tag_core(&generate_dek_core(), "Maria", 3, "a", 32).unwrap());
}
