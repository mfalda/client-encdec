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
    let pa: Vec<&str> = a.split('.').collect(); let pb: Vec<&str> = b.split('.').collect();
    assert_eq!(pa[1], pb[1]);
    assert_ne!(pa[3], pb[3]);
    let tok = search_token_core(&key, "Paolo", 3, "name", 0).unwrap();
    assert!(a.starts_with(&tok));
}
#[test] fn field_separation() {
    let key = k();
    let n = encrypt_core(&key, "Mario", 3, "name").unwrap();
    let s = encrypt_core(&key, "Martini", 3, "surname").unwrap();
    assert_ne!(n.split('.').nth(1), s.split('.').nth(1));
    assert!(decrypt_core(&key, &n, "surname").is_err());
}
#[test] fn splicing_rejected() {
    let key = k();
    let a = encrypt_core(&key, "Mario", 3, "name").unwrap();
    let b = encrypt_core(&key, "Lucia", 3, "name").unwrap();
    let pa: Vec<&str> = a.split('.').collect(); let pb: Vec<&str> = b.split('.').collect();
    let spliced = format!("v2.{}.{}.{}", pa[1], pb[2], pb[3]);
    assert!(decrypt_core(&key, &spliced, "name").is_err());
}
#[test] fn wrong_key_and_malformed_no_panic() {
    let key = k(); let other = k();
    let c = encrypt_core(&key, "Falda", 3, "surname").unwrap();
    assert!(decrypt_core(&other, &c, "surname").is_err());
    for bad in ["", "abc", "zz.zz.zz", "00.00.00", "v2.00.00.00", "v2.zz.00.00", "v2..."] {
        assert!(decrypt_core(&key, bad, "surname").is_err(), "{bad:?}");
    }
    assert!(encrypt_core("1234", "x", 3, "f").is_err());
}
#[test] fn reencrypt_moves_value_to_new_dek() {
    let (old, new) = (k(), k());
    let c = encrypt_core(&old, "Zoë Muñoz", 3, "name").unwrap();
    let c2 = reencrypt_core(&old, &new, &c, 3, "name", 32).unwrap();
    assert_eq!(decrypt_core(&new, &c2, "name").unwrap(), "Zoë Muñoz");
    assert!(decrypt_core(&old, &c2, "name").is_err());
}

#[test] fn separator_is_wikitext_safe() {
    let key = k();
    let c = encrypt_core(&key, "Zoë Muñoz", 3, "name").unwrap();
    assert!(!c.contains('|') && !c.contains('~') && !c.contains('*') && !c.contains('?') && !c.contains(' '));
}
#[test] fn padding_roundtrip_edge_cases() {
    let key = k();
    for t in ["", "a", "a\0", "\0", "\0\0\0", "é", "\u{80}", "x\u{80}", "ab\u{80}\0", &"z".repeat(200)] {
        for block in [1usize, 16, 32, 4096] {
            for pl in [0usize, 2, 3] {
                let c = encrypt_padded_core(&key, t, pl, "f", block).unwrap();
                assert_eq!(decrypt_core(&key, &c, "f").unwrap(), t, "{t:?} block={block} pl={pl}");
            }
        }
    }
}
#[test] fn padding_hides_length_within_a_block() {
    let key = k();
    let len = |t: &str| encrypt_padded_core(&key, t, 3, "name", 32).unwrap().len();
    // suffix lengths 0..=31 bytes all fit in one 32-byte block (31 + 1 marker byte = 32)
    let base = len("Mar");
    for n in 0..=31 { assert_eq!(len(&format!("Mar{}", "x".repeat(n))), base, "n={n}"); }
    assert!(len(&format!("Mar{}", "x".repeat(32))) > base); // next bucket
    // without padding (block = 1) lengths are visible
    let l1 = encrypt_padded_core(&key, "Marco", 3, "name", 1).unwrap().len();
    let l2 = encrypt_padded_core(&key, "Marcello", 3, "name", 1).unwrap().len();
    assert_ne!(l1, l2);
}
#[test] fn pad_block_bounds() {
    let key = k();
    assert!(encrypt_padded_core(&key, "x", 3, "f", 0).is_err());
    assert!(encrypt_padded_core(&key, "x", 3, "f", 4097).is_err());
}
#[test] fn search_token_truncation_for_smw() {
    let key = k();
    let full = search_token_core(&key, "Mar", 3, "name", 0).unwrap();
    let cut = search_token_core(&key, "Mar", 3, "name", 40).unwrap();
    assert_eq!(cut.len(), 40);
    assert!(full.starts_with(&cut));
    let c = encrypt_core(&key, "Marco", 3, "name").unwrap();
    assert!(c.starts_with(&cut));
    let other = search_token_core(&key, "Lui", 3, "name", 40).unwrap();
    assert!(!c.starts_with(&other));
}

// ---- compatibility with values written by v2.0.0 ('|' separator, unpadded suffix) ----
fn legacy_encrypt(key_hex: &str, text: &str, pref_len: usize, field: &str) -> String {
    use aes_gcm_siv::aead::{Aead, Payload};
    use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
    let c = Aes256GcmSiv::new_from_slice(&hex::decode(key_hex).unwrap()).unwrap();
    let idx = text.char_indices().nth(pref_len).map_or(text.len(), |(i, _)| i);
    let (p, s) = text.split_at(idx);
    let pct = c.encrypt(Nonce::from_slice(&[0u8; 12]),
        Payload { msg: p.as_bytes(), aad: format!("v2|prefix|{field}").as_bytes() }).unwrap();
    let nonce = [7u8; 12];
    let mut aad = format!("v2|suffix|{field}|").into_bytes();
    aad.extend_from_slice(&pct);
    let sct = c.encrypt(Nonce::from_slice(&nonce), Payload { msg: s.as_bytes(), aad: &aad }).unwrap();
    format!("v2|{}|{}|{}", hex::encode(pct), hex::encode(nonce), hex::encode(sct))
}
#[test] fn v2_0_0_values_are_still_decryptable_and_reencrypt_to_the_new_format() {
    let key = k();
    for t in ["Falda", "", "Muñoz", "Zoë Muñoz"] {
        let old = legacy_encrypt(&key, t, 3, "name");
        assert_eq!(decrypt_core(&key, &old, "name").unwrap(), t);
        let new = reencrypt_core(&key, &key, &old, 3, "name", 32).unwrap();
        assert!(new.starts_with("v2.") && !new.contains('|'));
        assert_eq!(decrypt_core(&key, &new, "name").unwrap(), t);
    }
}
