// Data layer (key = DEK).
use client_encdec::*;
fn k() -> String { generate_dek_core() }

#[test] fn roundtrip_ascii_utf8_empty() {
    let key = k();
    for t in ["Falda", "", "T", "Ts", "Muñoz", "Zoë", "Niccolò", "A\nB\rC\tD", "日本語テキスト"] {
        for pl in [0usize, 1, 3, 5] {
            let c = encrypt_core(&key, t, pl, "surname").unwrap();
            assert_eq!(decrypt_core(&key, &c, "surname").unwrap(), t, "{t} pl={pl}");
        }
    }
}
#[test] fn suffix_randomized_prefix_searchable() {
    let key = k();
    let a = encrypt_core(&key, "Paolo", 3, "name").unwrap();
    let b = encrypt_core(&key, "Paolo", 3, "name").unwrap();
    assert_ne!(a, b);
    let pa: Vec<&str> = a.split('|').collect(); let pb: Vec<&str> = b.split('|').collect();
    assert_eq!(pa[1], pb[1]);
    assert_ne!(pa[3], pb[3]);
    let tok = search_token_core(&key, "Paolo", 3, "name").unwrap();
    assert!(a.starts_with(&tok));
}
#[test] fn field_separation() {
    let key = k();
    let n = encrypt_core(&key, "Mario", 3, "name").unwrap();
    let s = encrypt_core(&key, "Martini", 3, "surname").unwrap();
    assert_ne!(n.split('|').nth(1), s.split('|').nth(1));
    assert!(decrypt_core(&key, &n, "surname").is_err());
}
#[test] fn splicing_rejected() {
    let key = k();
    let a = encrypt_core(&key, "Mario", 3, "name").unwrap();
    let b = encrypt_core(&key, "Lucia", 3, "name").unwrap();
    let pa: Vec<&str> = a.split('|').collect(); let pb: Vec<&str> = b.split('|').collect();
    let spliced = format!("v2|{}|{}|{}", pa[1], pb[2], pb[3]);
    assert!(decrypt_core(&key, &spliced, "name").is_err());
}
#[test] fn wrong_key_and_malformed_no_panic() {
    let key = k(); let other = k();
    let c = encrypt_core(&key, "Falda", 3, "surname").unwrap();
    assert!(decrypt_core(&other, &c, "surname").is_err());
    for bad in ["", "abc", "zz|zz|zz", "00|00|00", "v2|00|00|00", "v2|zz|00|00", "v2|||"] {
        assert!(decrypt_core(&key, bad, "surname").is_err(), "{bad:?}");
    }
    assert!(encrypt_core("1234", "x", 3, "f").is_err());
}
#[test] fn reencrypt_moves_value_to_new_dek() {
    let (old, new) = (k(), k());
    let c = encrypt_core(&old, "Zoë Muñoz", 3, "name").unwrap();
    let c2 = reencrypt_core(&old, &new, &c, 3, "name").unwrap();
    assert_eq!(decrypt_core(&new, &c2, "name").unwrap(), "Zoë Muñoz");
    assert!(decrypt_core(&old, &c2, "name").is_err());
}
