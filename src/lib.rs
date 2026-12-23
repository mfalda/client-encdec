#![allow(non_snake_case)]
//! client-encdec v3: client-side field-level encryption in WebAssembly with:
//! - HKDF-SHA256 (RFC 5869) domain-separated subkeys (`K_prefix`, `K_suffix`, `K_tag`, `K_index`);
//! - Canonical length-prefixed AAD with mandatory `record_id` binding (prevents row-swapping);
//! - RustCrypto `aes-gcm-siv` (table-free fixsliced AES on `wasm32`) and `argon2` with `zeroize`;
//! - Asymmetric per-user envelope slots (`X25519` + `HKDF` + `AES-256-GCM-SIV`) enabling
//!   user revocation without knowing other users' passwords;
//! - Per-user server pepper derivation (`HMAC-SHA256`) and t-of-n Shamir's Secret Sharing escrow;
//! - Three search modes: deterministic prefix (`searchToken`, Mode 1, legacy/zero-schema),
//!   bucketed HMAC search labels (`searchTag`, Mode 2, for large tables), and encrypted
//!   local-index blobs (`encryptIndexBlob`, Mode 3, recommended up to tens of thousands of records).
//!
//! Wire formats:
//! - Data v3  : "v3.<prefix_ct_hex>.<nonce_hex>.<suffix_ct_hex>"
//!              (when `pref_len == 0`, `<prefix_ct_hex>` is empty: "v3..<nonce_hex>.<suffix_ct_hex>")
//!              Legacy v2.x ("v2...." and "v2|...|...") values remain decryptable for migration.
//! - UserSlot : "uslot2|m=..,t=..,p=..|<salt_hex>|<nonce_hex>|<pk_hex>|<wrapped_sk_hex>"
//! - DekWrap  : "wrap2|<ephemeral_pk_hex>|<nonce_hex>|<wrapped_dek_hex>"
//! - Legacy   : "slot1|m=..,t=..,p=..|<salt_hex>|<nonce_hex>|<wrapped_dek_hex>"

use aes_gcm_siv::aead::{Aead, Payload};
use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use wasm_bindgen::prelude::*;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const FORMAT_V3: &str = "v3";
const FORMAT_V2: &str = "v2";
const SEP: char = '.'; // safe in wikitext, SMW, SQL LIKE, and case-insensitive SQL collations
/// Default ISO/IEC 7816-4 suffix padding block in bytes.
pub const DEFAULT_PAD_BLOCK: usize = 32;
const MAX_PAD_BLOCK: usize = 4096;

const USLOT_FORMAT: &str = "uslot2";
const WRAP_FORMAT: &str = "wrap2";
const LEGACY_SLOT_FORMAT: &str = "slot1";
const SSS_FORMAT: &str = "sss1";

const DET_NONCE: [u8; 12] = [0u8; 12]; // fixed nonce for deterministic prefix under dedicated K_prefix
const MIN_SECRET_BYTES: usize = 16;

// HKDF-SHA256 domain-separation info labels (RFC 5869)
const INFO_PREFIX: &[u8] = b"client-encdec v3 prefix";
const INFO_SUFFIX: &[u8] = b"client-encdec v3 suffix";
const INFO_TAG: &[u8] = b"client-encdec v3 tag";
const INFO_INDEX: &[u8] = b"client-encdec v3 index";
const INFO_DEK_WRAP: &[u8] = b"client-encdec v3 dek-wrap";
const INFO_PEPPER: &[u8] = b"client-encdec v3 user-pepper";

pub const MAX_TAG_BITS: usize = 32;

// ---------------------------------------------------------------- canonical AAD & HKDF helpers

/// Injective length-prefixed encoding for Associated Data and domain-separated MAC inputs.
/// Prevents boundary/concatenation collisions across arbitrary field names and record IDs.
fn encode_aad(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| 4 + p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn hex_dec(s: &str, what: &str) -> Result<Vec<u8>, String> {
    hex::decode(s).map_err(|_| format!("{what} is not valid hexadecimal"))
}

fn hex_dec_32(s: &str, what: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = Zeroizing::new(hex_dec(s, what)?);
    if raw.len() != 32 {
        return Err(format!("{what} must be 32 bytes"));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// Derives a domain-separated 256-bit subkey from a uniform 256-bit DEK via HKDF-SHA256 Expand.
fn derive_subkey(dek: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let hk = Hkdf::<Sha256>::from_prk(dek).map_err(|_| "invalid DEK length".to_string())?;
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *okm)
        .map_err(|_| "HKDF expansion failed".to_string())?;
    Ok(okm)
}

fn cipher_from_bytes(key: &[u8; 32]) -> Result<Aes256GcmSiv, String> {
    Aes256GcmSiv::new_from_slice(key).map_err(|_| "invalid key".to_string())
}

// ---------------------------------------------------------------- KDF parameters (Argon2id)

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iters: u32,
    pub lanes: u32,
}

/// 64 MiB, 10 iterations, 4 lanes (RFC 9106 memory-hard baseline).
pub const KDF_DEFAULT: KdfParams = KdfParams {
    mem_kib: 65536,
    iters: 10,
    lanes: 4,
};
/// Cheap parameters, ONLY for automated unit tests.
pub const KDF_FAST: KdfParams = KdfParams {
    mem_kib: 256,
    iters: 1,
    lanes: 1,
};

impl KdfParams {
    fn to_field(self) -> String {
        format!("m={},t={},p={}", self.mem_kib, self.iters, self.lanes)
    }

    fn from_field(s: &str) -> Result<Self, String> {
        let bad = || "invalid KDF parameters".to_string();
        let v: Vec<&str> = s.split(',').collect();
        if v.len() != 3 {
            return Err(bad());
        }
        let num = |p: &str, pre: &str| -> Result<u32, String> {
            p.strip_prefix(pre)
                .ok_or_else(bad)?
                .parse::<u32>()
                .map_err(|_| bad())
        };
        let k = KdfParams {
            mem_kib: num(v[0], "m=")?,
            iters: num(v[1], "t=")?,
            lanes: num(v[2], "p=")?,
        };
        k.check()?;
        Ok(k)
    }

    /// Bounds protect the browser from a hostile slot asking for excessive memory or time.
    fn check(&self) -> Result<(), String> {
        if self.lanes < 1 || self.lanes > 16 {
            return Err("lanes out of bounds (1..=16)".into());
        }
        if self.iters < 1 || self.iters > 50 {
            return Err("iterations out of bounds (1..=50)".into());
        }
        if self.mem_kib < 8 * self.lanes || self.mem_kib > 262_144 {
            return Err("memory out of bounds".into());
        }
        Ok(())
    }
}

fn derive_kek(
    pwd: &str,
    salt: &[u8],
    secret: &[u8],
    p: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if salt.len() < 16 {
        return Err("salt too short (min 16 bytes)".into());
    }
    if secret.len() < MIN_SECRET_BYTES {
        return Err("server secret too short (min 16 bytes)".into());
    }
    p.check()?;
    let params = Params::new(p.mem_kib, p.iters, p.lanes, Some(32))
        .map_err(|e| format!("invalid Argon2 parameters: {e}"))?;
    let a2 = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|e| format!("Argon2 init failed: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(pwd.as_bytes(), salt, &mut *out)
        .map_err(|e| format!("Argon2 hashing failed: {e}"))?;
    Ok(out)
}

// ---------------------------------------------------------------- DEK, per-user server pepper

pub fn generate_dek_core() -> String {
    let mut k = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *k);
    hex::encode(*k)
}

pub fn generate_secret_core() -> String {
    let mut k = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *k);
    hex::encode(*k)
}

/// Derives a per-user pepper on the server from the server master secret so that
/// the master secret never leaves the server and a compromised client cannot crack
/// other users' slots offline.
pub fn derive_user_pepper_core(master_secret_hex: &str, user_id: &str) -> Result<String, String> {
    let master = Zeroizing::new(hex_dec(master_secret_hex, "master secret")?);
    if master.len() < MIN_SECRET_BYTES {
        return Err("master secret too short (min 16 bytes)".into());
    }
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&master).map_err(|e| e.to_string())?;
    mac.update(&encode_aad(&[INFO_PEPPER, user_id.as_bytes()]));
    let out = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
    Ok(hex::encode(*out))
}

// ---------------------------------------------------------------- v3 asymmetric user slots (X25519)

fn uslot_aad(user_id: &str, params: &str, salt_hex: &str, pk_hex: &str) -> Vec<u8> {
    encode_aad(&[
        USLOT_FORMAT.as_bytes(),
        user_id.as_bytes(),
        params.as_bytes(),
        salt_hex.as_bytes(),
        pk_hex.as_bytes(),
    ])
}

fn wrap_aad(user_id: &str, eph_pk: &[u8; 32], recipient_pk: &[u8; 32]) -> Vec<u8> {
    encode_aad(&[WRAP_FORMAT.as_bytes(), user_id.as_bytes(), eph_pk, recipient_pk])
}

fn derive_wrap_key(
    shared_secret: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    user_id: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pk);
    salt[32..].copy_from_slice(recipient_pk);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; 32]);
    let info = encode_aad(&[INFO_DEK_WRAP, user_id.as_bytes()]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| "HKDF expansion failed".to_string())?;
    Ok(okm)
}

fn wrap_sk_in_uslot(
    pwd: &str,
    user_pepper: &[u8],
    user_id: &str,
    sk_bytes: &[u8; 32],
    pk_bytes: &[u8; 32],
    p: &KdfParams,
) -> Result<String, String> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let kek = derive_kek(pwd, &salt, user_pepper, p)?;
    let c = cipher_from_bytes(&kek)?;
    let params_str = p.to_field();
    let salt_hex = hex::encode(salt);
    let pk_hex = hex::encode(pk_bytes);
    let aad = uslot_aad(user_id, &params_str, &salt_hex, &pk_hex);
    let ct = c
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: sk_bytes, aad: &aad })
        .map_err(|_| "user slot encryption failed".to_string())?;
    Ok(format!(
        "{USLOT_FORMAT}|{params_str}|{salt_hex}|{}|{pk_hex}|{}",
        hex::encode(nonce),
        hex::encode(ct)
    ))
}

fn unwrap_sk_from_uslot(
    pwd: &str,
    user_pepper: &[u8],
    user_id: &str,
    private_slot: &str,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), String> {
    let wrong = || "wrong password, wrong pepper, or tampered user slot".to_string();
    let parts: Vec<&str> = private_slot.split('|').collect();
    if parts.len() != 6 || parts[0] != USLOT_FORMAT {
        return Err("unrecognized user slot format".into());
    }
    let params = KdfParams::from_field(parts[1])?;
    let salt = hex_dec(parts[2], "salt")?;
    let nonce = hex_dec(parts[3], "nonce")?;
    let pk_vec = hex_dec(parts[4], "public key")?;
    let ct = hex_dec(parts[5], "wrapped private key")?;
    if nonce.len() != 12 || pk_vec.len() != 32 {
        return Err("invalid nonce or public key length".into());
    }
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(&pk_vec);
    let kek = derive_kek(pwd, &salt, user_pepper, &params)?;
    let c = cipher_from_bytes(&kek)?;
    let aad = uslot_aad(user_id, parts[1], parts[2], parts[4]);
    let sk_vec = Zeroizing::new(
        c.decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad })
            .map_err(|_| wrong())?,
    );
    if sk_vec.len() != 32 {
        return Err(wrong());
    }
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    sk_bytes.copy_from_slice(&sk_vec);
    // Verify derived public key matches authenticated header public key.
    let derived_pk = PublicKey::from(&StaticSecret::from(*sk_bytes));
    if derived_pk.as_bytes() != &pk_bytes {
        return Err(wrong());
    }
    Ok((sk_bytes, pk_bytes))
}

/// Creates a new X25519 identity for `user_id`. Returns `(public_key_hex, private_slot)`.
/// `public_key_hex` is stored in clear so an administrator can re-wrap a rotated DEK for this
/// user without knowing their password; `private_slot` protects the secret key under Argon2id.
pub fn create_user_identity_with(
    pwd: &str,
    user_pepper_hex: &str,
    user_id: &str,
    p: &KdfParams,
) -> Result<(String, String), String> {
    let pepper = Zeroizing::new(hex_dec(user_pepper_hex, "user pepper")?);
    let mut sk_raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *sk_raw);
    let sk = StaticSecret::from(*sk_raw);
    let pk = PublicKey::from(&sk);
    let slot = wrap_sk_in_uslot(pwd, &pepper, user_id, &sk.to_bytes(), pk.as_bytes(), p)?;
    Ok((hex::encode(pk.as_bytes()), slot))
}

/// Wraps `dek_hex` under `recipient_pk_hex` (X25519 ephemeral-static ECDH + HKDF + AES-256-GCM-SIV).
/// Can be executed by an administrator during user onboarding or DEK rotation/revocation without
/// access to any user's password.
pub fn wrap_dek_for_user_core(
    dek_hex: &str,
    recipient_pk_hex: &str,
    user_id: &str,
) -> Result<String, String> {
    let dek = hex_dec_32(dek_hex, "DEK")?;
    let rec_pk_z = hex_dec_32(recipient_pk_hex, "recipient public key")?;
    let rec_pk = PublicKey::from(*rec_pk_z);

    let mut eph_raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *eph_raw);
    let eph_sk = StaticSecret::from(*eph_raw);
    let eph_pk = PublicKey::from(&eph_sk);

    let ss = eph_sk.diffie_hellman(&rec_pk);
    if !ss.was_contributory() {
        return Err("invalid recipient public key (low-order point)".into());
    }
    let k_wrap = derive_wrap_key(ss.as_bytes(), eph_pk.as_bytes(), rec_pk.as_bytes(), user_id)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let c = cipher_from_bytes(&k_wrap)?;
    let aad = wrap_aad(user_id, eph_pk.as_bytes(), rec_pk.as_bytes());
    let ct = c
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek.as_ref(), aad: &aad })
        .map_err(|_| "DEK wrapping failed".to_string())?;
    Ok(format!(
        "{WRAP_FORMAT}|{}|{}|{}",
        hex::encode(eph_pk.as_bytes()),
        hex::encode(nonce),
        hex::encode(ct)
    ))
}

/// Unwraps a `wrap2` DEK using a raw 32-byte X25519 private key (shared by user login & escrow recovery).
pub fn open_wrapped_dek_with_sk(
    sk_bytes: &[u8; 32],
    user_id: &str,
    wrapped_dek: &str,
) -> Result<String, String> {
    let wrong = || "wrong key or tampered wrapped DEK".to_string();
    let parts: Vec<&str> = wrapped_dek.split('|').collect();
    if parts.len() != 4 || parts[0] != WRAP_FORMAT {
        return Err("unrecognized wrapped DEK format".into());
    }
    let eph_pk_z = hex_dec_32(parts[1], "ephemeral public key")?;
    let nonce = hex_dec(parts[2], "nonce")?;
    let ct = hex_dec(parts[3], "wrapped DEK")?;
    if nonce.len() != 12 {
        return Err("invalid nonce length".into());
    }
    let sk = StaticSecret::from(*sk_bytes);
    let rec_pk = PublicKey::from(&sk);
    let eph_pk = PublicKey::from(*eph_pk_z);
    let ss = sk.diffie_hellman(&eph_pk);
    if !ss.was_contributory() {
        return Err(wrong());
    }
    let k_wrap = derive_wrap_key(ss.as_bytes(), eph_pk.as_bytes(), rec_pk.as_bytes(), user_id)?;
    let c = cipher_from_bytes(&k_wrap)?;
    let aad = wrap_aad(user_id, eph_pk.as_bytes(), rec_pk.as_bytes());
    let dek = Zeroizing::new(
        c.decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad })
            .map_err(|_| wrong())?,
    );
    if dek.len() != 32 {
        return Err(wrong());
    }
    Ok(hex::encode(dek.as_slice()))
}

/// Opens a user's `uslot2` with their password and per-user pepper, then unwraps `wrapped_dek`.
pub fn open_user_slot_core(
    pwd: &str,
    user_pepper_hex: &str,
    user_id: &str,
    private_slot: &str,
    wrapped_dek: &str,
) -> Result<String, String> {
    let pepper = Zeroizing::new(hex_dec(user_pepper_hex, "user pepper")?);
    let (sk_bytes, _) = unwrap_sk_from_uslot(pwd, &pepper, user_id, private_slot)?;
    open_wrapped_dek_with_sk(&sk_bytes, user_id, wrapped_dek)
}

/// Re-wraps the user's X25519 private key under a new password without touching `wrapped_dek` or DB data.
pub fn change_user_password_with(
    old_pwd: &str,
    new_pwd: &str,
    user_pepper_hex: &str,
    user_id: &str,
    private_slot: &str,
    p: &KdfParams,
) -> Result<String, String> {
    let pepper = Zeroizing::new(hex_dec(user_pepper_hex, "user pepper")?);
    let (sk_bytes, pk_bytes) = unwrap_sk_from_uslot(old_pwd, &pepper, user_id, private_slot)?;
    wrap_sk_in_uslot(new_pwd, &pepper, user_id, &sk_bytes, &pk_bytes, p)
}

/// Re-wraps the user's X25519 private key under a rotated per-user pepper.
pub fn rotate_user_pepper_with(
    pwd: &str,
    old_pepper_hex: &str,
    new_pepper_hex: &str,
    user_id: &str,
    private_slot: &str,
    p: &KdfParams,
) -> Result<String, String> {
    let old_p = Zeroizing::new(hex_dec(old_pepper_hex, "old user pepper")?);
    let new_p = Zeroizing::new(hex_dec(new_pepper_hex, "new user pepper")?);
    let (sk_bytes, pk_bytes) = unwrap_sk_from_uslot(pwd, &old_p, user_id, private_slot)?;
    wrap_sk_in_uslot(pwd, &new_p, user_id, &sk_bytes, &pk_bytes, p)
}

// ---------------------------------------------------------------- escrow recovery + Shamir Secret Sharing (GF(2^8))

/// Generates an offline X25519 recovery keypair `(public_key_hex, secret_key_hex)`.
/// Wrap the DEK with `wrap_dek_for_user_core(dek, escrow_pk, "escrow")` and split
/// `escrow_sk` among key custodians via `split_secret_core`.
pub fn generate_escrow_keypair_core() -> (String, String) {
    let mut sk_raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *sk_raw);
    let sk = StaticSecret::from(*sk_raw);
    let pk = PublicKey::from(&sk);
    (hex::encode(pk.as_bytes()), hex::encode(sk.to_bytes()))
}

pub fn open_escrow_wrap_core(
    escrow_sk_hex: &str,
    escrow_id: &str,
    wrapped_dek: &str,
) -> Result<String, String> {
    let sk = hex_dec_32(escrow_sk_hex, "escrow secret key")?;
    open_wrapped_dek_with_sk(&sk, escrow_id, wrapped_dek)
}

/// Adapter exposing the `rand` 0.8 `OsRng` (backed by `getrandom` with the `js` feature in WASM)
/// to `vsss-rs`, which requires `rand_core` 0.10.
struct OsRng10;

impl rand_core10::TryRng for OsRng10 {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(OsRng.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(OsRng.next_u64())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        OsRng.fill_bytes(dst);
        Ok(())
    }
}
impl rand_core10::TryCryptoRng for OsRng10 {}

/// Splits a hex-encoded secret (e.g., 32-byte escrow key) into `total_shares` Shamir shares
/// with reconstruction threshold `threshold` (2 <= threshold <= total_shares <= 255).
/// The arithmetic over GF(2^8) is delegated to `vsss-rs` (table-free, constant-time field operations);
/// this function only converts to and from the share text format `sss1|<x>|<t>|<hex>`.
pub fn split_secret_core(
    secret_hex: &str,
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<String>, String> {
    if threshold < 2 || total_shares < threshold {
        return Err("require 2 <= threshold <= total_shares <= 255".into());
    }
    let secret = Zeroizing::new(hex_dec(secret_hex, "secret")?);
    if secret.is_empty() {
        return Err("secret cannot be empty".into());
    }
    let mut raw = vsss_rs::Gf256::split_bytes(
        threshold as usize,
        total_shares as usize,
        secret.as_slice(),
        OsRng10,
    )
    .map_err(|e| format!("secret sharing failed: {e:?}"))?;
    let mut out = Vec::with_capacity(raw.len());
    for share in raw.iter_mut() {
        // vsss-rs layout: share[0] = identifier x, share[1..] = y values
        out.push(format!(
            "{SSS_FORMAT}|{}|{threshold}|{}",
            share[0],
            hex::encode(&share[1..])
        ));
        share.zeroize();
    }
    Ok(out)
}

/// Reconstructs a hex-encoded secret from at least `threshold` Shamir shares.
pub fn combine_shares_core(shares: &[String]) -> Result<String, String> {
    if shares.len() < 2 {
        return Err("at least 2 shares are required".into());
    }
    let mut parsed: Vec<(u8, u8, Zeroizing<Vec<u8>>)> = Vec::with_capacity(shares.len());
    for s in shares {
        let parts: Vec<&str> = s.split('|').collect();
        if parts.len() != 4 || parts[0] != SSS_FORMAT {
            return Err("unrecognized share format".into());
        }
        let x: u8 = parts[1].parse().map_err(|_| "invalid share index".to_string())?;
        let t: u8 = parts[2].parse().map_err(|_| "invalid share threshold".to_string())?;
        if x == 0 || t < 2 {
            return Err("invalid share metadata".into());
        }
        let data = Zeroizing::new(hex_dec(parts[3], "share data")?);
        parsed.push((x, t, data));
    }
    let threshold = parsed[0].1 as usize;
    let secret_len = parsed[0].2.len();
    if secret_len == 0 || parsed.len() < threshold {
        return Err("insufficient shares for threshold".into());
    }
    for (i, (xi, ti, di)) in parsed.iter().enumerate() {
        if *ti as usize != threshold || di.len() != secret_len {
            return Err("inconsistent share parameters".into());
        }
        for (xj, _, _) in &parsed[..i] {
            if xi == xj {
                return Err("duplicate share index".into());
            }
        }
    }
    let mut subset: Vec<Vec<u8>> = parsed[..threshold]
        .iter()
        .map(|(x, _, d)| {
            let mut v = Vec::with_capacity(1 + d.len());
            v.push(*x);
            v.extend_from_slice(d);
            v
        })
        .collect();
    let res = vsss_rs::Gf256::combine_bytes(&subset);
    for v in subset.iter_mut() {
        v.zeroize();
    }
    let out = Zeroizing::new(res.map_err(|e| format!("secret recombination failed: {e:?}"))?);
    Ok(hex::encode(out.as_slice()))
}

// ---------------------------------------------------------------- legacy v2 symmetric slots (slot1)

fn legacy_slot_aad(user_id: &str, params: &str, salt_hex: &str) -> Vec<u8> {
    format!("{LEGACY_SLOT_FORMAT}|{user_id}|{params}|{salt_hex}").into_bytes()
}

pub fn create_slot_with(
    pwd: &str,
    secret_hex: &str,
    user_id: &str,
    dek_hex: &str,
    p: &KdfParams,
) -> Result<String, String> {
    let secret = Zeroizing::new(hex_dec(secret_hex, "secret")?);
    let dek = hex_dec_32(dek_hex, "DEK")?;
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let kek = derive_kek(pwd, &salt, &secret, p)?;
    let c = cipher_from_bytes(&kek)?;
    let (params, salt_hex) = ((*p).to_field(), hex::encode(salt));
    let ct = c
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: dek.as_ref(),
                aad: &legacy_slot_aad(user_id, &params, &salt_hex),
            },
        )
        .map_err(|_| "slot encryption failed".to_string())?;
    Ok(format!(
        "{LEGACY_SLOT_FORMAT}|{params}|{salt_hex}|{}|{}",
        hex::encode(nonce),
        hex::encode(ct)
    ))
}

pub fn open_slot_core(
    pwd: &str,
    secret_hex: &str,
    user_id: &str,
    slot: &str,
) -> Result<String, String> {
    let wrong = || "wrong password, wrong secret, or tampered slot".to_string();
    let parts: Vec<&str> = slot.split('|').collect();
    if parts.len() != 5 || parts[0] != LEGACY_SLOT_FORMAT {
        return Err("unrecognized slot format".into());
    }
    let params = KdfParams::from_field(parts[1])?;
    let salt = hex_dec(parts[2], "salt")?;
    let nonce = hex_dec(parts[3], "nonce")?;
    let ct = hex_dec(parts[4], "slot")?;
    if nonce.len() != 12 {
        return Err("invalid nonce length".into());
    }
    let secret = Zeroizing::new(hex_dec(secret_hex, "secret")?);
    let kek = derive_kek(pwd, &salt, &secret, &params)?;
    let c = cipher_from_bytes(&kek)?;
    let dek = Zeroizing::new(
        c.decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &legacy_slot_aad(user_id, parts[1], parts[2]),
            },
        )
        .map_err(|_| wrong())?,
    );
    if dek.len() != 32 {
        return Err(wrong());
    }
    Ok(hex::encode(dek.as_slice()))
}

pub fn change_password_with(
    old: &str,
    new: &str,
    secret_hex: &str,
    user_id: &str,
    slot: &str,
    p: &KdfParams,
) -> Result<String, String> {
    let dek = open_slot_core(old, secret_hex, user_id, slot)?;
    create_slot_with(new, secret_hex, user_id, &dek, p)
}

pub fn rotate_secret_with(
    pwd: &str,
    old_secret: &str,
    new_secret: &str,
    user_id: &str,
    slot: &str,
    p: &KdfParams,
) -> Result<String, String> {
    let dek = open_slot_core(pwd, old_secret, user_id, slot)?;
    create_slot_with(pwd, new_secret, user_id, &dek, p)
}

// ---------------------------------------------------------------- data encryption (v3 + v2 migration read)

/// Splits after `pref_len` Unicode scalar values (never inside a UTF-8 sequence).
fn split_chars(text: &str, pref_len: usize) -> (&str, &str) {
    let idx = text
        .char_indices()
        .nth(pref_len)
        .map_or(text.len(), |(i, _)| i);
    text.split_at(idx)
}

const ERR_EMPTY_RECORD_ID: &str = "record_id must not be empty: it binds each ciphertext to its row";

fn aad_v3_prefix(field: &str) -> Vec<u8> {
    encode_aad(&[FORMAT_V3.as_bytes(), b"prefix", field.as_bytes()])
}

fn aad_v3_suffix(field: &str, record_id: &str, prefix_ct: &[u8]) -> Vec<u8> {
    encode_aad(&[
        FORMAT_V3.as_bytes(),
        b"suffix",
        field.as_bytes(),
        record_id.as_bytes(),
        prefix_ct,
    ])
}

fn aad_v2_prefix(field: &str) -> Vec<u8> {
    format!("{FORMAT_V2}|prefix|{field}").into_bytes()
}

fn aad_v2_suffix(field: &str, prefix_ct: &[u8]) -> Vec<u8> {
    let mut a = format!("{FORMAT_V2}|suffix|{field}|").into_bytes();
    a.extend_from_slice(prefix_ct);
    a
}

/// ISO/IEC 7816-4 padding: append 0x80, then zeros up to a multiple of `block`.
fn pad(msg: &[u8], block: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(msg.len() + block);
    v.extend_from_slice(msg);
    v.push(0x80);
    let target = v.len().div_ceil(block) * block;
    v.resize(target, 0);
    v
}

fn unpad(mut v: Vec<u8>) -> Result<Vec<u8>, String> {
    while v.last() == Some(&0) {
        v.pop();
    }
    if v.pop() != Some(0x80) {
        return Err("invalid padding".into());
    }
    Ok(v)
}

const MAX_PREF_LEN: usize = MAX_PAD_BLOCK / 4;

/// Deterministic prefix plaintext, padded (ISO/IEC 7816-4) to one fixed block of `4 * pref_len + 1`
/// bytes: a prefix of `pref_len` characters has at most `4 * pref_len` UTF-8 bytes, so every prefix
/// ciphertext has the same length and does not reveal non-ASCII characters or names shorter than
/// `pref_len`.
fn pad_prefix(p: &str, pref_len: usize) -> Vec<u8> {
    pad(p.as_bytes(), 4 * pref_len + 1)
}

/// Encrypts `text` in v3 format using HKDF-derived `K_prefix` (if `pref_len > 0`) and `K_suffix`,
/// binding `field` and `record_id` in canonical length-prefixed AAD to prevent row-swapping.
/// When `pref_len == 0` (recommended with `searchTag` or local indexing), deterministic prefix
/// encryption is skipped completely (`v3..<nonce>.<suffix_ct>`).
/// Returns an error if `record_id` is empty.
pub fn encrypt_padded_core(
    key_hex: &str,
    text: &str,
    pref_len: usize,
    field: &str,
    record_id: &str,
    pad_block: usize,
) -> Result<String, String> {
    if pad_block == 0 || pad_block > MAX_PAD_BLOCK {
        return Err("pad_block out of bounds (1..=4096)".into());
    }
    if record_id.is_empty() {
        return Err(ERR_EMPTY_RECORD_ID.into());
    }
    if pref_len > MAX_PREF_LEN {
        return Err("pref_len out of bounds (0..=1024)".into());
    }
    let dek = hex_dec_32(key_hex, "DEK")?;
    let (pct, suffix_plain) = if pref_len > 0 {
        let (p, s) = split_chars(text, pref_len);
        let k_pref = derive_subkey(&dek, INFO_PREFIX)?;
        let c_pref = cipher_from_bytes(&k_pref)?;
        let pct = c_pref
            .encrypt(
                Nonce::from_slice(&DET_NONCE),
                Payload {
                    msg: &pad_prefix(p, pref_len),
                    aad: &aad_v3_prefix(field),
                },
            )
            .map_err(|_| "prefix encryption failed".to_string())?;
        (pct, s)
    } else {
        (Vec::new(), text)
    };
    let k_suff = derive_subkey(&dek, INFO_SUFFIX)?;
    let c_suff = cipher_from_bytes(&k_suff)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let sct = c_suff
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &pad(suffix_plain.as_bytes(), pad_block),
                aad: &aad_v3_suffix(field, record_id, &pct),
            },
        )
        .map_err(|_| "suffix encryption failed".to_string())?;
    Ok(format!(
        "{FORMAT_V3}{SEP}{}{SEP}{}{SEP}{}",
        hex::encode(&pct),
        hex::encode(nonce),
        hex::encode(&sct)
    ))
}

pub fn encrypt_core(
    key_hex: &str,
    text: &str,
    pref_len: usize,
    field: &str,
    record_id: &str,
) -> Result<String, String> {
    encrypt_padded_core(key_hex, text, pref_len, field, record_id, DEFAULT_PAD_BLOCK)
}

/// Deterministic prefix token (`v3.<prefix_ct>.`) for SQL `LIKE 'token%'` queries.
/// Uses `K_prefix` derived from DEK via HKDF-SHA256.
pub fn search_token_core(
    key_hex: &str,
    prefix: &str,
    pref_len: usize,
    field: &str,
    max_chars: usize,
) -> Result<String, String> {
    if pref_len == 0 || pref_len > MAX_PREF_LEN {
        return Err("pref_len must be in 1..=1024 for deterministic searchToken".into());
    }
    let dek = hex_dec_32(key_hex, "DEK")?;
    let k_pref = derive_subkey(&dek, INFO_PREFIX)?;
    let c_pref = cipher_from_bytes(&k_pref)?;
    let (p, _) = split_chars(prefix, pref_len);
    let pct = c_pref
        .encrypt(
            Nonce::from_slice(&DET_NONCE),
            Payload {
                msg: &pad_prefix(p, pref_len),
                aad: &aad_v3_prefix(field),
            },
        )
        .map_err(|_| "prefix encryption failed".to_string())?;
    let mut token = format!("{FORMAT_V3}{SEP}{}{SEP}", hex::encode(pct));
    if max_chars > 0 && token.len() > max_chars {
        token.truncate(max_chars);
    }
    Ok(token)
}

/// Decrypts a `v3` ciphertext (enforcing `field` and `record_id` binding) or a legacy `v2` ciphertext.
/// A `v3` ciphertext requires a non-empty `record_id`; legacy `v2` values carry none.
pub fn decrypt_core(
    key_hex: &str,
    ct: &str,
    field: &str,
    record_id: &str,
) -> Result<String, String> {
    let dek = hex_dec_32(key_hex, "DEK")?;
    if ct.starts_with("v3.") {
        if record_id.is_empty() {
            return Err(ERR_EMPTY_RECORD_ID.into());
        }
        let parts: Vec<&str> = ct.split(SEP).collect();
        if parts.len() != 4 || parts[0] != FORMAT_V3 {
            return Err("unrecognized ciphertext format".into());
        }
        let pct = if parts[1].is_empty() {
            Vec::new()
        } else {
            hex_dec(parts[1], "prefix")?
        };
        let nonce = hex_dec(parts[2], "nonce")?;
        let sct = hex_dec(parts[3], "suffix")?;
        if nonce.len() != 12 {
            return Err("invalid nonce length".into());
        }
        let mut out = if pct.is_empty() {
            String::new()
        } else {
            let k_pref = derive_subkey(&dek, INFO_PREFIX)?;
            let c_pref = cipher_from_bytes(&k_pref)?;
            let p = c_pref
                .decrypt(
                    Nonce::from_slice(&DET_NONCE),
                    Payload {
                        msg: &pct,
                        aad: &aad_v3_prefix(field),
                    },
                )
                .map_err(|_| "wrong key or tampered data".to_string())?;
            // Padded prefix (current format); prefixes written before padding was introduced
            // carry no 0x80 terminator (or are not valid UTF-8 once "unpadded") and are read as is,
            // so that `reencrypt_core` can migrate them.
            let p = match unpad(p.clone()) {
                Ok(u) if std::str::from_utf8(&u).is_ok() => u,
                _ => p,
            };
            String::from_utf8(p).map_err(|_| "invalid UTF-8".to_string())?
        };
        let k_suff = derive_subkey(&dek, INFO_SUFFIX)?;
        let c_suff = cipher_from_bytes(&k_suff)?;
        let s_padded = c_suff
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &sct,
                    aad: &aad_v3_suffix(field, record_id, &pct),
                },
            )
            .map_err(|_| "wrong key, mismatched record/field, or tampered data".to_string())?;
        let s = unpad(s_padded)?;
        out.push_str(&String::from_utf8(s).map_err(|_| "invalid UTF-8".to_string())?);
        return Ok(out);
    }
    // Legacy v2.x read path for zero-downtime migration to v3 via `reencrypt_core`.
    let legacy_pipe = ct.contains('|');
    let parts: Vec<&str> = ct.split(if legacy_pipe { '|' } else { SEP }).collect();
    if parts.len() != 4 || parts[0] != FORMAT_V2 {
        return Err("unrecognized ciphertext format".into());
    }
    let pct = hex_dec(parts[1], "prefix")?;
    let nonce = hex_dec(parts[2], "nonce")?;
    let sct = hex_dec(parts[3], "suffix")?;
    if nonce.len() != 12 {
        return Err("invalid nonce length".into());
    }
    let c = cipher_from_bytes(&dek)?;
    let p = c
        .decrypt(
            Nonce::from_slice(&DET_NONCE),
            Payload {
                msg: &pct,
                aad: &aad_v2_prefix(field),
            },
        )
        .map_err(|_| "wrong key or tampered data".to_string())?;
    let s = c
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &sct,
                aad: &aad_v2_suffix(field, &pct),
            },
        )
        .map_err(|_| "wrong key or tampered data".to_string())?;
    let mut out = String::from_utf8(p).map_err(|_| "invalid UTF-8".to_string())?;
    let s = if legacy_pipe { s } else { unpad(s)? };
    out.push_str(&String::from_utf8(s).map_err(|_| "invalid UTF-8".to_string())?);
    Ok(out)
}

/// Re-encrypts a value (v2 or v3) under `new_key` in v3 format with record binding.
pub fn reencrypt_core(
    old_key: &str,
    new_key: &str,
    ct: &str,
    pref_len: usize,
    field: &str,
    record_id: &str,
    pad_block: usize,
) -> Result<String, String> {
    let plain = decrypt_core(old_key, ct, field, record_id)?;
    encrypt_padded_core(new_key, &plain, pref_len, field, record_id, pad_block)
}

// ---------------------------------------------------------------- local encrypted index blobs

/// Encrypts a serialized client-side search index blob (e.g. for IndexedDB caching)
/// under dedicated HKDF subkey `K_index`, authenticated with `index_name`.
pub fn encrypt_index_blob_core(
    key_hex: &str,
    plaintext: &str,
    index_name: &str,
) -> Result<String, String> {
    let dek = hex_dec_32(key_hex, "DEK")?;
    let k_idx = derive_subkey(&dek, INFO_INDEX)?;
    let c = cipher_from_bytes(&k_idx)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let aad = encode_aad(&[FORMAT_V3.as_bytes(), b"index", index_name.as_bytes()]);
    let ct = c
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| "index encryption failed".to_string())?;
    Ok(format!("idx3.{}.{}", hex::encode(nonce), hex::encode(ct)))
}

/// Decrypts a serialized client-side search index blob previously created with `encrypt_index_blob_core`.
pub fn decrypt_index_blob_core(
    key_hex: &str,
    blob: &str,
    index_name: &str,
) -> Result<String, String> {
    let parts: Vec<&str> = blob.split(SEP).collect();
    if parts.len() != 3 || parts[0] != "idx3" {
        return Err("unrecognized index blob format".into());
    }
    let nonce = hex_dec(parts[1], "nonce")?;
    let ct = hex_dec(parts[2], "ciphertext")?;
    if nonce.len() != 12 {
        return Err("invalid nonce length".into());
    }
    let dek = hex_dec_32(key_hex, "DEK")?;
    let k_idx = derive_subkey(&dek, INFO_INDEX)?;
    let c = cipher_from_bytes(&k_idx)?;
    let aad = encode_aad(&[FORMAT_V3.as_bytes(), b"index", index_name.as_bytes()]);
    let pt = c
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &ct, aad: &aad },
        )
        .map_err(|_| "wrong key or tampered index blob".to_string())?;
    String::from_utf8(pt).map_err(|_| "invalid UTF-8".to_string())
}

// ---------------------------------------------------------------- search normalisation

/// Normalisation for search terms, after the accent-removal rule of CirrusSearch (MediaWiki):
/// NFKD, upper case, lower case, remove combining marks, NFC, then `_ - ' ’ ʼ` and all white
/// space are removed ("De Luca", "De-Luca" and "D'Angelo" become "deluca", "deluca", "dangelo").
pub fn normalize_search_core(text: &str) -> String {
    use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};
    let lowered = text.nfkd().collect::<String>().to_uppercase().to_lowercase();
    lowered
        .chars()
        .filter(|c| !is_combining_mark(*c))
        .nfc()
        .filter(|c| !c.is_whitespace() && !matches!(c, '_' | '-' | '\'' | '\u{2019}' | '\u{02BC}'))
        .collect()
}

// ---------------------------------------------------------------- search labels (buckets)

/// Search label for bucketed prefix search (v3): the top `bits` bits (1..=32) of
/// `HMAC-SHA256(K_tag, encode_aad("v3", "tag", field, prefix))`, where
/// `K_tag = HKDF-Expand(DEK, "client-encdec v3 tag")` and `prefix` is the first `pref_len`
/// characters of `normalize_search_core(term)`.
pub fn search_tag_core(
    key_hex: &str,
    term: &str,
    pref_len: usize,
    field: &str,
    bits: usize,
) -> Result<String, String> {
    if bits == 0 || bits > MAX_TAG_BITS {
        return Err("bits out of bounds (1..=32)".into());
    }
    let dek = hex_dec_32(key_hex, "DEK")?;
    let k_tag = derive_subkey(&dek, INFO_TAG)?;
    let prefix: String = normalize_search_core(term).chars().take(pref_len).collect();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*k_tag).map_err(|e| e.to_string())?;
    mac.update(&encode_aad(&[
        FORMAT_V3.as_bytes(),
        b"tag",
        field.as_bytes(),
        prefix.as_bytes(),
    ]));
    let out = mac.finalize().into_bytes();
    let v = u32::from_be_bytes([out[0], out[1], out[2], out[3]]) >> (32 - bits);
    Ok(format!("{:0width$x}", v, width = bits.div_ceil(4)))
}

// ---------------------------------------------------------------- WASM bindings (errors -> JS exceptions)

fn js<T>(r: Result<T, String>) -> Result<T, JsError> {
    r.map_err(|e| JsError::new(&e))
}

#[wasm_bindgen]
pub fn generateDek() -> String {
    generate_dek_core()
}

#[wasm_bindgen]
pub fn generateSecret() -> String {
    generate_secret_core()
}

#[wasm_bindgen]
pub fn deriveUserPepper(masterSecret: &str, userId: &str) -> Result<String, JsError> {
    js(derive_user_pepper_core(masterSecret, userId))
}

/// Returns JSON `{"publicKey":"...","privateSlot":"uslot2|..."}`.
#[wasm_bindgen]
pub fn createUserIdentity(
    password: &str,
    userPepper: &str,
    userId: &str,
) -> Result<String, JsError> {
    let (pk, slot) = js(create_user_identity_with(
        password,
        userPepper,
        userId,
        &KDF_DEFAULT,
    ))?;
    Ok(format!(r#"{{"publicKey":"{pk}","privateSlot":"{slot}"}}"#))
}

#[wasm_bindgen]
pub fn wrapDekForUser(
    dek: &str,
    recipientPublicKey: &str,
    userId: &str,
) -> Result<String, JsError> {
    js(wrap_dek_for_user_core(dek, recipientPublicKey, userId))
}

#[wasm_bindgen]
pub fn openUserSlot(
    password: &str,
    userPepper: &str,
    userId: &str,
    privateSlot: &str,
    wrappedDek: &str,
) -> Result<String, JsError> {
    js(open_user_slot_core(
        password,
        userPepper,
        userId,
        privateSlot,
        wrappedDek,
    ))
}

#[wasm_bindgen]
pub fn changeUserPassword(
    oldPassword: &str,
    newPassword: &str,
    userPepper: &str,
    userId: &str,
    privateSlot: &str,
) -> Result<String, JsError> {
    js(change_user_password_with(
        oldPassword,
        newPassword,
        userPepper,
        userId,
        privateSlot,
        &KDF_DEFAULT,
    ))
}

#[wasm_bindgen]
pub fn rotateUserPepper(
    password: &str,
    oldPepper: &str,
    newPepper: &str,
    userId: &str,
    privateSlot: &str,
) -> Result<String, JsError> {
    js(rotate_user_pepper_with(
        password,
        oldPepper,
        newPepper,
        userId,
        privateSlot,
        &KDF_DEFAULT,
    ))
}

/// Returns JSON `{"publicKey":"...","secretKey":"..."}` for offline recovery escrow.
#[wasm_bindgen]
pub fn generateEscrowKeypair() -> String {
    let (pk, sk) = generate_escrow_keypair_core();
    format!(r#"{{"publicKey":"{pk}","secretKey":"{sk}"}}"#)
}

#[wasm_bindgen]
pub fn openEscrowWrap(
    escrowSecretKey: &str,
    escrowId: &str,
    wrappedDek: &str,
) -> Result<String, JsError> {
    js(open_escrow_wrap_core(escrowSecretKey, escrowId, wrappedDek))
}

#[wasm_bindgen]
pub fn splitSecret(secretHex: &str, threshold: u8, totalShares: u8) -> Result<Box<[JsValue]>, JsError> {
    let shares = js(split_secret_core(secretHex, threshold, totalShares))?;
    Ok(shares.into_iter().map(JsValue::from).collect::<Vec<_>>().into_boxed_slice())
}

#[wasm_bindgen]
pub fn combineShares(shares: Box<[JsValue]>) -> Result<String, JsError> {
    let list: Result<Vec<String>, String> = shares
        .iter()
        .map(|v| v.as_string().ok_or_else(|| "share must be a string".to_string()))
        .collect();
    js(combine_shares_core(&js(list)?))
}

// Legacy v2 slot exports (kept for backward compatibility)
#[wasm_bindgen]
pub fn createSlot(
    password: &str,
    secret: &str,
    userId: &str,
    dek: &str,
) -> Result<String, JsError> {
    js(create_slot_with(password, secret, userId, dek, &KDF_DEFAULT))
}

#[wasm_bindgen]
pub fn openSlot(
    password: &str,
    secret: &str,
    userId: &str,
    slot: &str,
) -> Result<String, JsError> {
    js(open_slot_core(password, secret, userId, slot))
}

#[wasm_bindgen]
pub fn changePassword(
    oldPassword: &str,
    newPassword: &str,
    secret: &str,
    userId: &str,
    slot: &str,
) -> Result<String, JsError> {
    js(change_password_with(
        oldPassword,
        newPassword,
        secret,
        userId,
        slot,
        &KDF_DEFAULT,
    ))
}

#[wasm_bindgen]
pub fn rotateSecret(
    password: &str,
    oldSecret: &str,
    newSecret: &str,
    userId: &str,
    slot: &str,
) -> Result<String, JsError> {
    js(rotate_secret_with(
        password,
        oldSecret,
        newSecret,
        userId,
        slot,
        &KDF_DEFAULT,
    ))
}

#[wasm_bindgen]
pub fn encryptText(
    key: &str,
    text: &str,
    prefLen: usize,
    field: &str,
    recordId: Option<String>,
    padBlock: Option<usize>,
) -> Result<String, JsError> {
    js(encrypt_padded_core(
        key,
        text,
        prefLen,
        field,
        recordId.as_deref().unwrap_or(""),
        padBlock.unwrap_or(DEFAULT_PAD_BLOCK),
    ))
}

#[wasm_bindgen]
pub fn searchToken(
    key: &str,
    prefix: &str,
    prefLen: usize,
    field: &str,
    maxChars: Option<usize>,
) -> Result<String, JsError> {
    js(search_token_core(
        key,
        prefix,
        prefLen,
        field,
        maxChars.unwrap_or(0),
    ))
}

#[wasm_bindgen]
pub fn decryptText(
    key: &str,
    ct: &str,
    field: &str,
    recordId: Option<String>,
) -> Result<String, JsError> {
    js(decrypt_core(
        key,
        ct,
        field,
        recordId.as_deref().unwrap_or(""),
    ))
}

#[wasm_bindgen]
pub fn normalizeSearch(text: &str) -> String {
    normalize_search_core(text)
}

#[wasm_bindgen]
pub fn searchTag(
    key: &str,
    term: &str,
    prefLen: usize,
    field: &str,
    bits: usize,
) -> Result<String, JsError> {
    js(search_tag_core(key, term, prefLen, field, bits))
}

#[wasm_bindgen]
pub fn reencryptText(
    oldKey: &str,
    newKey: &str,
    ct: &str,
    prefLen: usize,
    field: &str,
    recordId: Option<String>,
    padBlock: Option<usize>,
) -> Result<String, JsError> {
    js(reencrypt_core(
        oldKey,
        newKey,
        ct,
        prefLen,
        field,
        recordId.as_deref().unwrap_or(""),
        padBlock.unwrap_or(DEFAULT_PAD_BLOCK),
    ))
}

#[wasm_bindgen]
pub fn encryptIndexBlob(key: &str, plaintext: &str, indexName: &str) -> Result<String, JsError> {
    js(encrypt_index_blob_core(key, plaintext, indexName))
}

#[wasm_bindgen]
pub fn decryptIndexBlob(key: &str, blob: &str, indexName: &str) -> Result<String, JsError> {
    js(decrypt_index_blob_core(key, blob, indexName))
}
