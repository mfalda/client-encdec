// Data layer tests for client-encdec v3 (HKDF subkeys, canonical AAD, record binding,
// pref_len=0 fast path, local encrypted index blobs, and legacy v2 migration).
use client_encdec::*;

fn k() -> String {
    generate_dek_core()
}

#[test]
fn roundtrip_ascii_utf8_empty_with_record_binding() {
    let key = k();
    for t in [
        "Falda",
        "",
        "T",
        "Ts",
        "Muñoz",
        "Zoë",
        "Niccolò",
        "A\nB\rC\tD",
        "日本語テキスト",
    ] {
        for pl in [0usize, 1, 3, 5] {
            let c = encrypt_core(&key, t, pl, "patients.surname", "rec-42").unwrap();
            assert!(c.starts_with("v3."));
            if pl == 0 {
                assert!(c.starts_with("v3.."), "pref_len=0 must omit deterministic prefix");
            }
            assert_eq!(
                decrypt_core(&key, &c, "patients.surname", "rec-42").unwrap(),
                t,
                "{t} pl={pl}"
            );
        }
    }
}

#[test]
fn row_swapping_cut_and_paste_is_rejected() {
    // Major critique #1: swapping a ciphertext from Patient A to Patient B must fail AEAD auth.
    let key = k();
    for pl in [0usize, 3] {
        let ct_a = encrypt_core(&key, "Rossi", pl, "patients.surname", "patient-A").unwrap();
        let ct_b = encrypt_core(&key, "Bianchi", pl, "patients.surname", "patient-B").unwrap();
        assert_eq!(decrypt_core(&key, &ct_a, "patients.surname", "patient-A").unwrap(), "Rossi");
        assert_eq!(decrypt_core(&key, &ct_b, "patients.surname", "patient-B").unwrap(), "Bianchi");
        // Cross-patient swap must fail
        assert!(decrypt_core(&key, &ct_a, "patients.surname", "patient-B").is_err());
        assert!(decrypt_core(&key, &ct_b, "patients.surname", "patient-A").is_err());
    }
}

#[test]
fn canonical_aad_prevents_boundary_collisions() {
    // "a|b" + "c" must never collide with "a" + "b|c" because AAD uses length-prefixing.
    let key = k();
    let c = encrypt_core(&key, "Diagnosis X", 0, "a|b", "c").unwrap();
    assert!(decrypt_core(&key, &c, "a", "b|c").is_err());
    assert!(decrypt_core(&key, &c, "a|b|", "c").is_err());
    assert_eq!(decrypt_core(&key, &c, "a|b", "c").unwrap(), "Diagnosis X");
}

#[test]
fn suffix_randomized_prefix_searchable_across_records() {
    let key = k();
    let a = encrypt_core(&key, "Paolo", 3, "name", "rec-1").unwrap();
    let b = encrypt_core(&key, "Paolo", 3, "name", "rec-2").unwrap();
    assert_ne!(a, b);
    let pa: Vec<&str> = a.split('.').collect();
    let pb: Vec<&str> = b.split('.').collect();
    // Deterministic prefix matches across records so LIKE queries work
    assert_eq!(pa[1], pb[1]);
    // Suffix is randomized and bound to record_id
    assert_ne!(pa[3], pb[3]);
    let tok = search_token_core(&key, "Paolo", 3, "name", 0).unwrap();
    assert!(a.starts_with(&tok));
    assert!(b.starts_with(&tok));
}

#[test]
fn field_separation() {
    let key = k();
    let n = encrypt_core(&key, "Mario", 3, "name", "1").unwrap();
    let s = encrypt_core(&key, "Martini", 3, "surname", "1").unwrap();
    assert_ne!(n.split('.').nth(1), s.split('.').nth(1));
    assert!(decrypt_core(&key, &n, "surname", "1").is_err());
}

#[test]
fn splicing_rejected() {
    let key = k();
    let a = encrypt_core(&key, "Mario", 3, "name", "1").unwrap();
    let b = encrypt_core(&key, "Lucia", 3, "name", "1").unwrap();
    let pa: Vec<&str> = a.split('.').collect();
    let pb: Vec<&str> = b.split('.').collect();
    let spliced = format!("v3.{}.{}.{}", pa[1], pb[2], pb[3]);
    assert!(decrypt_core(&key, &spliced, "name", "1").is_err());
}

#[test]
fn wrong_key_and_malformed_no_panic() {
    let key = k();
    let other = k();
    let c = encrypt_core(&key, "Falda", 3, "surname", "1").unwrap();
    assert!(decrypt_core(&other, &c, "surname", "1").is_err());
    for bad in [
        "",
        "abc",
        "zz.zz.zz",
        "00.00.00",
        "v3.00.00.00",
        "v3.zz.00.00",
        "v3...",
        "v2.00.00.00",
    ] {
        assert!(decrypt_core(&key, bad, "surname", "1").is_err(), "{bad:?}");
    }
    assert!(encrypt_core("1234", "x", 3, "f", "1").is_err());
    assert!(search_token_core(&key, "Mar", 0, "f", 0).is_err());
}

#[test]
fn reencrypt_moves_value_to_new_dek() {
    let (old, new) = (k(), k());
    let c = encrypt_core(&old, "Zoë Muñoz", 3, "name", "rec-9").unwrap();
    let c2 = reencrypt_core(&old, &new, &c, 0, "name", "rec-9", 32).unwrap();
    assert!(c2.starts_with("v3.."));
    assert_eq!(decrypt_core(&new, &c2, "name", "rec-9").unwrap(), "Zoë Muñoz");
    assert!(decrypt_core(&old, &c2, "name", "rec-9").is_err());
}

#[test]
fn separator_is_wikitext_and_sql_like_safe() {
    let key = k();
    let c = encrypt_core(&key, "Zoë Muñoz", 3, "name", "1").unwrap();
    for ch in ['|', '~', '*', '?', ' ', '%', '_'] {
        assert!(!c.contains(ch), "must not contain {ch:?}");
    }
    assert_eq!(c, c.to_ascii_lowercase(), "lowercase hex is immune to case-insensitive SQL collations");
}

#[test]
fn padding_roundtrip_edge_cases() {
    let key = k();
    for t in [
        "",
        "a",
        "a\0",
        "\0",
        "\0\0\0",
        "é",
        "\u{80}",
        "x\u{80}",
        "ab\u{80}\0",
        &"z".repeat(200),
    ] {
        for block in [1usize, 16, 32, 4096] {
            for pl in [0usize, 2, 3] {
                let c = encrypt_padded_core(&key, t, pl, "f", "r1", block).unwrap();
                assert_eq!(
                    decrypt_core(&key, &c, "f", "r1").unwrap(),
                    t,
                    "{t:?} block={block} pl={pl}"
                );
            }
        }
    }
}

#[test]
fn padding_hides_length_within_a_block() {
    let key = k();
    let len = |t: &str| encrypt_padded_core(&key, t, 3, "name", "r1", 32).unwrap().len();
    let base = len("Mar");
    for n in 0..=31 {
        assert_eq!(len(&format!("Mar{}", "x".repeat(n))), base, "n={n}");
    }
    assert!(len(&format!("Mar{}", "x".repeat(32))) > base);
    let l1 = encrypt_padded_core(&key, "Marco", 3, "name", "r1", 1).unwrap().len();
    let l2 = encrypt_padded_core(&key, "Marcello", 3, "name", "r1", 1).unwrap().len();
    assert_ne!(l1, l2);
}

#[test]
fn pad_block_bounds() {
    let key = k();
    assert!(encrypt_padded_core(&key, "x", 3, "f", "1", 0).is_err());
    assert!(encrypt_padded_core(&key, "x", 3, "f", "1", 4097).is_err());
}

#[test]
fn search_token_truncation_for_smw() {
    let key = k();
    let full = search_token_core(&key, "Mar", 3, "name", 0).unwrap();
    let cut = search_token_core(&key, "Mar", 3, "name", 40).unwrap();
    assert_eq!(cut.len(), 40);
    assert!(full.starts_with(&cut));
    let c = encrypt_core(&key, "Marco", 3, "name", "1").unwrap();
    assert!(c.starts_with(&cut));
    let other = search_token_core(&key, "Lui", 3, "name", 40).unwrap();
    assert!(!c.starts_with(&other));
}

#[test]
fn local_encrypted_index_blob_roundtrip_and_domain_binding() {
    let key = k();
    let other = k();
    let payload = r#"[{"id":"p1","fn":"mario","sn":"rossi"}]"#;
    let blob = encrypt_index_blob_core(&key, payload, "patients_idx_v1").unwrap();
    assert!(blob.starts_with("idx3."));
    assert_eq!(
        decrypt_index_blob_core(&key, &blob, "patients_idx_v1").unwrap(),
        payload
    );
    assert!(decrypt_index_blob_core(&key, &blob, "other_idx").is_err());
    assert!(decrypt_index_blob_core(&other, &blob, "patients_idx_v1").is_err());
}

// ---- backward compatibility with values written by v2.0.0 and v2.1.0 ----
fn legacy_v2_encrypt(key_hex: &str, text: &str, pref_len: usize, field: &str, pipe: bool) -> String {
    use aes_gcm_siv::aead::{Aead, Payload};
    use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
    let c = Aes256GcmSiv::new_from_slice(&hex::decode(key_hex).unwrap()).unwrap();
    let idx = text.char_indices().nth(pref_len).map_or(text.len(), |(i, _)| i);
    let (p, s) = text.split_at(idx);
    let pct = c
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: p.as_bytes(),
                aad: format!("v2|prefix|{field}").as_bytes(),
            },
        )
        .unwrap();
    let nonce = [7u8; 12];
    let mut aad = format!("v2|suffix|{field}|").into_bytes();
    aad.extend_from_slice(&pct);
    let msg = if pipe {
        s.as_bytes().to_vec()
    } else {
        let mut v = s.as_bytes().to_vec();
        v.push(0x80);
        let target = v.len().div_ceil(32) * 32;
        v.resize(target, 0);
        v
    };
    let sct = c
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &msg, aad: &aad })
        .unwrap();
    let sep = if pipe { '|' } else { '.' };
    format!("v2{sep}{}{sep}{}{sep}{}", hex::encode(pct), hex::encode(nonce), hex::encode(sct))
}

#[test]
fn v2_values_decrypt_and_migrate_cleanly_to_v3() {
    let key = k();
    for pipe in [true, false] {
        for t in ["Falda", "", "Muñoz", "Zoë Muñoz"] {
            let old = legacy_v2_encrypt(&key, t, 3, "name", pipe);
            assert_eq!(decrypt_core(&key, &old, "name", "rec-7").unwrap(), t);
            let migrated = reencrypt_core(&key, &key, &old, 0, "name", "rec-7", 32).unwrap();
            assert!(migrated.starts_with("v3.."));
            assert_eq!(decrypt_core(&key, &migrated, "name", "rec-7").unwrap(), t);
            assert!(decrypt_core(&key, &migrated, "name", "rec-8").is_err());
        }
    }
}

#[test]
fn empty_record_id_is_rejected_for_v3() {
    let key = k();
    for pl in [0, 3] {
        assert!(encrypt_core(&key, "Rossi", pl, "surname", "").is_err());
        assert!(encrypt_padded_core(&key, "Rossi", pl, "surname", "", 32).is_err());
    }
    let ct = encrypt_core(&key, "Rossi", 0, "surname", "p-1").unwrap();
    assert!(decrypt_core(&key, &ct, "surname", "").is_err());
    // Positive control: the same ciphertext opens with its own id and not with another.
    assert_eq!(decrypt_core(&key, &ct, "surname", "p-1").unwrap(), "Rossi");
    assert!(decrypt_core(&key, &ct, "surname", "p-2").is_err());
    // Legacy v2 values carry no record id and stay readable, but cannot be re-encrypted unbound.
    let old = legacy_v2_encrypt(&key, "Falda", 3, "name", false);
    assert_eq!(decrypt_core(&key, &old, "name", "").unwrap(), "Falda");
    assert!(reencrypt_core(&key, &key, &old, 0, "name", "", 32).is_err());
}

#[test]
fn prefix_ciphertext_has_fixed_length_whatever_the_prefix() {
    // Padding of the deterministic prefix: ASCII, non-ASCII and shorter-than-pref_len prefixes
    // produce ciphertexts of identical length (4 * 3 + 1 padded bytes + 16-byte tag = 58 hex chars).
    let k = generate_dek_core();
    for (i, name) in ["Rossi", "Zoë", "Li", "Ünal", "李明华", "A"].iter().enumerate() {
        let id = format!("p-{i}");
        let ct = encrypt_core(&k, name, 3, "surname", &id).unwrap();
        let prefix_hex = ct.split('.').nth(1).unwrap();
        assert_eq!(prefix_hex.len(), 58, "{name}");
        assert_eq!(decrypt_core(&k, &ct, "surname", &id).unwrap(), *name);
        let tok = search_token_core(&k, name, 3, "surname", 0).unwrap();
        assert!(ct.starts_with(&tok), "{name}");
    }
    assert!(encrypt_core(&k, "x", 1025, "f", "r").is_err());
    assert!(search_token_core(&k, "x", 1025, "f", 0).is_err());
}

#[test]
fn v3_prefixes_written_before_padding_still_decrypt_and_migrate() {
    // Ciphertexts produced by the previous v3 code (unpadded deterministic prefix), DEK = 0x0f * 32.
    let k = "0f".repeat(32);
    let old = [
        ("Rossi", "p-1", "v3.393e4f0b4736f1017bb854965c8dc4941e1a35.c7ddfe7601d1a680aeed8663.1242c5aadab4a65a725be7db87a3e888f66779c45341b2a0f2fe16e111526777a594869ea3dc16c038faa55432c0fb03"),
        ("Zoë", "p-2", "v3.9dc4be5037e06c33e6966b7352ee005bcf216b0d.4f58431b691ee95ce8e78c9f.5287a92162c5fbd84c91dfd5ac107bed24de4de61946e5dd40f8509eabd6442196218318c186a91fa80e9c4681a9ba4f"),
        ("Li", "p-3", "v3.fd613d74733a7d2205b284b20a0ad9e80892.780028ab3111bbde1fd7c81e.de6ab7f5d04e9f96d77fb748d6af92106e72c33d664598d3c025c66314c452643f48a892a0af98920ac835f082e9060e"),
    ];
    for (plain, id, ct) in old {
        assert_eq!(decrypt_core(&k, ct, "surname", id).unwrap(), plain);
        let migrated = reencrypt_core(&k, &k, ct, 3, "surname", id, 32).unwrap();
        assert_eq!(migrated.split('.').nth(1).unwrap().len(), 58);
        assert_eq!(decrypt_core(&k, &migrated, "surname", id).unwrap(), plain);
        // Negative control: the legacy ciphertext is still bound to its record
        assert!(decrypt_core(&k, ct, "surname", "p-other").is_err());
    }
}
