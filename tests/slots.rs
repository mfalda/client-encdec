// DEK/KEK hierarchy with server-side secret. Uses KDF_FAST for speed (one ignored test uses KDF_DEFAULT).
use client_encdec::*;

const P: KdfParams = KDF_FAST;

fn setup() -> (String, String, String) { (generate_dek_core(), generate_secret_core(), "marco".to_string()) }

#[test] fn slot_roundtrip_and_wrong_password() {
    let (dek, secret, uid) = setup();
    let slot = create_slot_with("correct horse battery", &secret, &uid, &dek, &P).unwrap();
    assert_eq!(open_slot_core("correct horse battery", &secret, &uid, &slot).unwrap(), dek);
    assert!(open_slot_core("wrong", &secret, &uid, &slot).is_err());
}
#[test] fn db_only_attacker_cannot_test_guesses_without_secret() {
    // The attacker has the slot (it is in the DB) and even the RIGHT password guess,
    // but not the server secret: the slot must not open.
    let (dek, secret, uid) = setup();
    let slot = create_slot_with("correct horse battery", &secret, &uid, &dek, &P).unwrap();
    let other_secret = generate_secret_core();
    assert!(open_slot_core("correct horse battery", &other_secret, &uid, &slot).is_err());
}
#[test] fn secret_too_short_or_not_hex_rejected() {
    let (dek, _s, uid) = setup();
    assert!(create_slot_with("pw", "abcd", &uid, &dek, &P).is_err());
    assert!(create_slot_with("pw", "zz", &uid, &dek, &P).is_err());
    assert!(create_slot_with("pw", &"00".repeat(16), &uid, &dek[..10], &P).is_err());
}
#[test] fn two_users_one_dek() {
    let (dek, secret, _) = setup();
    let a = create_slot_with("pw-marco", &secret, "marco", &dek, &P).unwrap();
    let b = create_slot_with("pw-angela", &secret, "angela", &dek, &P).unwrap();
    assert_ne!(a, b);
    let da = open_slot_core("pw-marco", &secret, "marco", &a).unwrap();
    let db = open_slot_core("pw-angela", &secret, "angela", &b).unwrap();
    assert_eq!(da, db);
    let c = encrypt_core(&da, "Falda", 3, "surname").unwrap();
    assert_eq!(decrypt_core(&db, &c, "surname").unwrap(), "Falda");
}
#[test] fn same_password_gives_different_slots() {
    let (dek, secret, uid) = setup();
    let a = create_slot_with("pw", &secret, &uid, &dek, &P).unwrap();
    let b = create_slot_with("pw", &secret, &uid, &dek, &P).unwrap();
    assert_ne!(a, b); // random salt and nonce
}
#[test] fn slot_is_bound_to_user() {
    let (dek, secret, _) = setup();
    let slot = create_slot_with("pw", &secret, "marco", &dek, &P).unwrap();
    assert!(open_slot_core("pw", &secret, "angela", &slot).is_err());
}
#[test] fn change_password_keeps_dek_and_data() {
    let (dek, secret, uid) = setup();
    let data = encrypt_core(&dek, "Zoë Muñoz", 3, "name").unwrap();
    let slot = create_slot_with("old-pw", &secret, &uid, &dek, &P).unwrap();
    let new_slot = change_password_with("old-pw", "new-pw", &secret, &uid, &slot, &P).unwrap();
    let dek2 = open_slot_core("new-pw", &secret, &uid, &new_slot).unwrap();
    assert_eq!(dek2, dek);
    assert_eq!(decrypt_core(&dek2, &data, "name").unwrap(), "Zoë Muñoz"); // data untouched
    assert!(open_slot_core("old-pw", &secret, &uid, &new_slot).is_err());
    assert!(change_password_with("not-the-old", "x", &secret, &uid, &slot, &P).is_err());
}
#[test] fn rotate_secret_keeps_dek() {
    let (dek, secret, uid) = setup();
    let slot = create_slot_with("pw", &secret, &uid, &dek, &P).unwrap();
    let new_secret = generate_secret_core();
    let s2 = rotate_secret_with("pw", &secret, &new_secret, &uid, &slot, &P).unwrap();
    assert_eq!(open_slot_core("pw", &new_secret, &uid, &s2).unwrap(), dek);
    assert!(open_slot_core("pw", &secret, &uid, &s2).is_err());
}
#[test] fn deleting_a_slot_does_not_revoke_but_rotating_the_dek_does() {
    let (dek, secret, _) = setup();
    let leaver_slot = create_slot_with("pw-x", &secret, "x", &dek, &P).unwrap();
    let leaver_dek = open_slot_core("pw-x", &secret, "x", &leaver_slot).unwrap(); // X noted the DEK down
    let before = encrypt_core(&dek, "dato vecchio", 3, "name").unwrap();
    // slot deleted from the DB, but X still has the DEK and old data:
    assert_eq!(decrypt_core(&leaver_dek, &before, "name").unwrap(), "dato vecchio");
    // rotation: new DEK, re-encrypt, new slots for the remaining users
    let new_dek = generate_dek_core();
    let after = reencrypt_core(&dek, &new_dek, &before, 3, "name", 32).unwrap();
    let new_data = encrypt_core(&new_dek, "dato nuovo", 3, "name").unwrap();
    assert!(decrypt_core(&leaver_dek, &after, "name").is_err());     // re-encrypted data: no
    assert!(decrypt_core(&leaver_dek, &new_data, "name").is_err());  // new data: no
    assert_eq!(decrypt_core(&leaver_dek, &before, "name").unwrap(), "dato vecchio"); // old copy: still readable
}
#[test] fn hostile_or_malformed_slots_never_panic() {
    let (dek, secret, uid) = setup();
    let good = create_slot_with("pw", &secret, &uid, &dek, &P).unwrap();
    let parts: Vec<&str> = good.split('|').collect();
    let huge = format!("slot1|m=4000000000,t=10,p=4|{}|{}|{}", parts[2], parts[3], parts[4]);
    let slow = format!("slot1|m=65536,t=9999,p=4|{}|{}|{}", parts[2], parts[3], parts[4]);
    let weak = format!("slot1|m=8,t=1,p=1|{}|{}|{}", parts[2], parts[3], parts[4]);
    for bad in ["", "abc", "slot1|||", "slot1|m=1,t=1,p=1|00|00|00", "slot2|a|b|c|d", &huge, &slow, &weak] {
        assert!(open_slot_core("pw", &secret, &uid, bad).is_err(), "{bad:?}");
    }
    // tampering with params breaks authentication (params are in the AAD)
    let tampered = format!("slot1|m=512,t=1,p=1|{}|{}|{}", parts[2], parts[3], parts[4]);
    assert!(open_slot_core("pw", &secret, &uid, &tampered).is_err());
}

#[test] #[ignore] // run with: cargo test --release --test slots -- --ignored --nocapture
fn default_params_timing() {
    let (dek, secret, uid) = setup();
    let t = std::time::Instant::now();
    let slot = create_slot_with("pw", &secret, &uid, &dek, &KDF_DEFAULT).unwrap();
    let t_create = t.elapsed();
    let t = std::time::Instant::now();
    assert_eq!(open_slot_core("pw", &secret, &uid, &slot).unwrap(), dek);
    println!("native release: createSlot {:?}, openSlot {:?}", t_create, t.elapsed());
}
