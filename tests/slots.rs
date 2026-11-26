// Key hierarchy tests: per-user pepper derivation, v3 asymmetric X25519 envelope slots
// (revocation without knowing other users' passwords), Shamir Secret Sharing escrow recovery,
// and legacy v2 symmetric slots.
use client_encdec::*;

const P: KdfParams = KDF_FAST;

#[test]
fn per_user_pepper_isolates_users_from_master_secret() {
    let master = generate_secret_core();
    let p_marco = derive_user_pepper_core(&master, "marco").unwrap();
    let p_angela = derive_user_pepper_core(&master, "angela").unwrap();
    assert_ne!(p_marco, p_angela);
    assert_ne!(p_marco, master);
    // Deterministic for same (master, userId)
    assert_eq!(p_marco, derive_user_pepper_core(&master, "marco").unwrap());
    // Compromising marco's pepper cannot open angela's slot
    let dek = generate_dek_core();
    let (pk_a, slot_a) = create_user_identity_with("pw-angela", &p_angela, "angela", &P).unwrap();
    let wrap_a = wrap_dek_for_user_core(&dek, &pk_a, "angela").unwrap();
    assert_eq!(
        open_user_slot_core("pw-angela", &p_angela, "angela", &slot_a, &wrap_a).unwrap(),
        dek
    );
    assert!(open_user_slot_core("pw-angela", &p_marco, "angela", &slot_a, &wrap_a).is_err());
}

#[test]
fn v3_asymmetric_revocation_without_knowing_remaining_users_passwords() {
    // Major critique #2: revoking Carol rotates DEK and re-wraps for Alice & Bob using
    // only their stored public keys — zero access to Alice's or Bob's passwords!
    let master = generate_secret_core();
    let dek1 = generate_dek_core();

    let p_alice = derive_user_pepper_core(&master, "alice").unwrap();
    let p_bob = derive_user_pepper_core(&master, "bob").unwrap();
    let p_carol = derive_user_pepper_core(&master, "carol").unwrap();

    let (pk_a, slot_a) = create_user_identity_with("alice-secret-pw", &p_alice, "alice", &P).unwrap();
    let (pk_b, slot_b) = create_user_identity_with("bob-secret-pw", &p_bob, "bob", &P).unwrap();
    let (pk_c, slot_c) = create_user_identity_with("carol-secret-pw", &p_carol, "carol", &P).unwrap();

    let wrap_a1 = wrap_dek_for_user_core(&dek1, &pk_a, "alice").unwrap();
    let wrap_b1 = wrap_dek_for_user_core(&dek1, &pk_b, "bob").unwrap();
    let wrap_c1 = wrap_dek_for_user_core(&dek1, &pk_c, "carol").unwrap();

    // All three open DEK1
    assert_eq!(open_user_slot_core("alice-secret-pw", &p_alice, "alice", &slot_a, &wrap_a1).unwrap(), dek1);
    assert_eq!(open_user_slot_core("bob-secret-pw", &p_bob, "bob", &slot_b, &wrap_b1).unwrap(), dek1);
    let carol_dek1 = open_user_slot_core("carol-secret-pw", &p_carol, "carol", &slot_c, &wrap_c1).unwrap();
    assert_eq!(carol_dek1, dek1);

    let ct1 = encrypt_core(&dek1, "Rossi", 0, "surname", "p-101").unwrap();

    // Revoke Carol: Alice (admin) generates DEK2, re-encrypts DB, and wraps DEK2 for Alice & Bob
    // using ONLY pk_a and pk_b (Bob's password is NEVER needed!).
    let dek2 = generate_dek_core();
    let ct2 = reencrypt_core(&dek1, &dek2, &ct1, 0, "surname", "p-101", 32).unwrap();
    let wrap_a2 = wrap_dek_for_user_core(&dek2, &pk_a, "alice").unwrap();
    let wrap_b2 = wrap_dek_for_user_core(&dek2, &pk_b, "bob").unwrap();

    // Bob logs in with his existing password + existing private_slot and gets DEK2!
    let bob_dek2 = open_user_slot_core("bob-secret-pw", &p_bob, "bob", &slot_b, &wrap_b2).unwrap();
    assert_eq!(bob_dek2, dek2);
    assert_eq!(decrypt_core(&bob_dek2, &ct2, "surname", "p-101").unwrap(), "Rossi");

    // Alice also gets DEK2
    assert_eq!(open_user_slot_core("alice-secret-pw", &p_alice, "alice", &slot_a, &wrap_a2).unwrap(), dek2);

    // Carol cannot decrypt re-encrypted record with old DEK1, nor open Bob's wrap2
    assert!(decrypt_core(&carol_dek1, &ct2, "surname", "p-101").is_err());
    assert!(open_user_slot_core("carol-secret-pw", &p_carol, "carol", &slot_c, &wrap_b2).is_err());
}

#[test]
fn v3_password_and_pepper_change_preserve_wrapped_dek() {
    let master1 = generate_secret_core();
    let master2 = generate_secret_core();
    let p1 = derive_user_pepper_core(&master1, "marco").unwrap();
    let p2 = derive_user_pepper_core(&master2, "marco").unwrap();
    let dek = generate_dek_core();

    let (pk, slot1) = create_user_identity_with("old-pw", &p1, "marco", &P).unwrap();
    let wrapped = wrap_dek_for_user_core(&dek, &pk, "marco").unwrap();

    // Password change keeps pk/sk -> wrapped_dek is untouched!
    let slot2 = change_user_password_with("old-pw", "new-pw", &p1, "marco", &slot1, &P).unwrap();
    assert_eq!(open_user_slot_core("new-pw", &p1, "marco", &slot2, &wrapped).unwrap(), dek);
    assert!(open_user_slot_core("old-pw", &p1, "marco", &slot2, &wrapped).is_err());

    // Pepper rotation also preserves wrapped_dek
    let slot3 = rotate_user_pepper_with("new-pw", &p1, &p2, "marco", &slot2, &P).unwrap();
    assert_eq!(open_user_slot_core("new-pw", &p2, "marco", &slot3, &wrapped).unwrap(), dek);
    assert!(open_user_slot_core("new-pw", &p1, "marco", &slot3, &wrapped).is_err());
}

#[test]
fn v3_user_slot_and_wrap_reject_user_id_swap_and_tampering() {
    let p = generate_secret_core();
    let dek = generate_dek_core();
    let (pk, slot) = create_user_identity_with("pw", &p, "marco", &P).unwrap();
    let wrap = wrap_dek_for_user_core(&dek, &pk, "marco").unwrap();

    // Wrong user_id rejected
    assert!(open_user_slot_core("pw", &p, "angela", &slot, &wrap).is_err());
    // Wrap bound to wrong user_id rejected
    let wrap_other_uid = wrap_dek_for_user_core(&dek, &pk, "angela").unwrap();
    assert!(open_user_slot_core("pw", &p, "marco", &slot, &wrap_other_uid).is_err());
    // Low-order X25519 public key rejected
    assert!(wrap_dek_for_user_core(&dek, &"00".repeat(32), "marco").is_err());
}

#[test]
fn escrow_recovery_with_shamir_secret_sharing() {
    let dek = generate_dek_core();
    let (escrow_pk, escrow_sk) = generate_escrow_keypair_core();
    let escrow_wrap = wrap_dek_for_user_core(&dek, &escrow_pk, "hospital-escrow").unwrap();

    // Split escrow secret key 3-of-5 among hospital security officers
    let shares = split_secret_core(&escrow_sk, 3, 5).unwrap();
    assert_eq!(shares.len(), 5);

    // 2 shares must fail
    assert!(combine_shares_core(&shares[0..2]).is_err());
    // Duplicate share must fail
    assert!(combine_shares_core(&[shares[0].clone(), shares[0].clone(), shares[1].clone()]).is_err());

    // Any 3 shares reconstruct the exact escrow secret key and recover DEK
    for combo in [
        [0, 1, 2],
        [0, 2, 4],
        [1, 3, 4],
        [2, 3, 4],
    ] {
        let subset: Vec<String> = combo.iter().map(|&i| shares[i].clone()).collect();
        let recovered_sk = combine_shares_core(&subset).unwrap();
        assert_eq!(recovered_sk, escrow_sk);
        let recovered_dek = open_escrow_wrap_core(&recovered_sk, "hospital-escrow", &escrow_wrap).unwrap();
        assert_eq!(recovered_dek, dek);
    }
}

// ---- Legacy v2 symmetric slot tests (backward compatibility) ----

fn legacy_setup() -> (String, String, String) {
    (generate_dek_core(), generate_secret_core(), "marco".to_string())
}

#[test]
fn legacy_slot_roundtrip_and_wrong_password() {
    let (dek, secret, uid) = legacy_setup();
    let slot = create_slot_with("correct horse battery", &secret, &uid, &dek, &P).unwrap();
    assert_eq!(open_slot_core("correct horse battery", &secret, &uid, &slot).unwrap(), dek);
    assert!(open_slot_core("wrong", &secret, &uid, &slot).is_err());
}

#[test]
fn legacy_hostile_or_malformed_slots_never_panic() {
    let (dek, secret, uid) = legacy_setup();
    let good = create_slot_with("pw", &secret, &uid, &dek, &P).unwrap();
    let parts: Vec<&str> = good.split('|').collect();
    let huge = format!("slot1|m=4000000000,t=10,p=4|{}|{}|{}", parts[2], parts[3], parts[4]);
    let slow = format!("slot1|m=65536,t=9999,p=4|{}|{}|{}", parts[2], parts[3], parts[4]);
    let weak = format!("slot1|m=8,t=1,p=1|{}|{}|{}", parts[2], parts[3], parts[4]);
    for bad in [
        "",
        "abc",
        "slot1|||",
        "slot1|m=1,t=1,p=1|00|00|00",
        "slot2|a|b|c|d",
        &huge,
        &slow,
        &weak,
    ] {
        assert!(open_slot_core("pw", &secret, &uid, bad).is_err(), "{bad:?}");
    }
    let tampered = format!("slot1|m=512,t=1,p=1|{}|{}|{}", parts[2], parts[3], parts[4]);
    assert!(open_slot_core("pw", &secret, &uid, &tampered).is_err());
}

#[test]
#[ignore] // run with: cargo test --release --test slots -- --ignored --nocapture
fn default_params_timing() {
    let master = generate_secret_core();
    let pepper = derive_user_pepper_core(&master, "marco").unwrap();
    let dek = generate_dek_core();
    let t = std::time::Instant::now();
    let (pk, slot) = create_user_identity_with("pw", &pepper, "marco", &KDF_DEFAULT).unwrap();
    let t_create = t.elapsed();
    let wrap = wrap_dek_for_user_core(&dek, &pk, "marco").unwrap();
    let t = std::time::Instant::now();
    assert_eq!(open_user_slot_core("pw", &pepper, "marco", &slot, &wrap).unwrap(), dek);
    println!("native release: createUserIdentity {:?}, openUserSlot {:?}", t_create, t.elapsed());
}

#[test]
fn full_dek_rotation_preserves_every_record_and_search_label() {
    // Rotation of the whole table (rare event): every field is re-encrypted under the new DEK
    // and every Mode-2 label is recomputed. Nothing is lost: all values decrypt to the same
    // plaintext, new labels/tokens match, old DEK no longer opens anything.
    let dek1 = generate_dek_core();
    let dek2 = generate_dek_core();
    assert_ne!(dek1, dek2);
    let rows = [
        ("p-1", "Rossi", "Maria"),
        ("p-2", "Bianchi", "Giuseppe"),
        ("p-3", "D'Angelo", "Zoë"),
        ("p-4", "Esposito", "Anna Maria"),
    ];
    for (id, surname, name) in rows {
        // Mode 1 (deterministic prefix) for surname, Mode 2 (label, no prefix) for name
        let s1 = encrypt_core(&dek1, surname, 3, "surname", id).unwrap();
        let n1 = encrypt_core(&dek1, name, 0, "name", id).unwrap();
        let tag1 = search_tag_core(&dek1, name, 3, "name", 8).unwrap();

        let s2 = reencrypt_core(&dek1, &dek2, &s1, 3, "surname", id, 32).unwrap();
        let n2 = reencrypt_core(&dek1, &dek2, &n1, 0, "name", id, 32).unwrap();
        let tag2 = search_tag_core(&dek2, name, 3, "name", 8).unwrap();

        assert_eq!(decrypt_core(&dek2, &s2, "surname", id).unwrap(), surname);
        assert_eq!(decrypt_core(&dek2, &n2, "name", id).unwrap(), name);
        assert!(decrypt_core(&dek1, &s2, "surname", id).is_err());
        assert!(decrypt_core(&dek1, &n2, "name", id).is_err());

        // The prefix token under the new DEK matches the new ciphertext and not the old one
        let tok2 = search_token_core(&dek2, surname, 3, "surname", 0).unwrap();
        let tok1 = search_token_core(&dek1, surname, 3, "surname", 0).unwrap();
        assert!(s2.starts_with(&tok2));
        assert!(!s2.starts_with(&tok1));

        // Labels are recomputed from the plaintext under the new key (generic check:
        // deterministic under the new key, independent of the old one)
        assert_eq!(tag2, search_tag_core(&dek2, name, 3, "name", 8).unwrap());
        let _ = tag1; // old label is not carried over; with 8 bits it may collide by chance
    }
}

#[test]
fn shamir_shares_from_the_former_hand_written_code_still_combine() {
    // Positive control: shares produced by the previous in-tree GF(2^8) implementation
    // (same field polynomial 0x11b) are recovered by the vsss-rs based code, for every triple.
    let secret = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f";
    let old: Vec<String> = [
        "sss1|1|3|75f49607228991853d952a25491a33a05f3712977e7b87c81d713279c03215a0",
        "sss1|2|3|acaf95bbbe559030f8e5944409841e185a8072c6c9798db16d3352e3386e5213",
        "sss1|3|3|d94a218fd88967c24de914da8c43c34715965212e3677cfee8ebda5124b1b9bc",
        "sss1|4|3|40d16a9573ef9d2f6cea421320724a55f97ab28a7cdd937dd442d0dc52682248",
        "sss1|5|3|3534dea115336addd9e6c28da5b5970ab66c925e56c36232519a586e4eb7c9e7",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for i in 0..5 {
        for j in (i + 1)..5 {
            for k in (j + 1)..5 {
                let subset = vec![old[i].clone(), old[j].clone(), old[k].clone()];
                assert_eq!(combine_shares_core(&subset).unwrap(), secret, "{i}{j}{k}");
            }
        }
    }
    // Negative control: a flipped hex digit in one share yields a different secret
    let mut bad = vec![old[0].clone(), old[1].clone(), old[2].clone()];
    bad[1] = bad[1].replacen("acaf", "acae", 1);
    assert_ne!(combine_shares_core(&bad).unwrap(), secret);
}

#[test]
fn shamir_new_shares_have_expected_shape_and_never_leak_the_secret_byte_pattern() {
    let secret = "ab".repeat(32);
    let shares = split_secret_core(&secret, 2, 4).unwrap();
    assert_eq!(shares.len(), 4);
    for (i, s) in shares.iter().enumerate() {
        let p: Vec<&str> = s.split('|').collect();
        assert_eq!((p[0], p[1], p[2]), ("sss1", (i + 1).to_string().as_str(), "2"));
        assert_eq!(p[3].len(), 64);
        assert_ne!(p[3], secret);
    }
    assert!(split_secret_core(&secret, 1, 3).is_err());
    assert!(split_secret_core(&secret, 4, 3).is_err());
    assert!(split_secret_core("", 2, 3).is_err());
}
