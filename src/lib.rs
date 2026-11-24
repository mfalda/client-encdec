#![allow(non_snake_case)]
//! client-encdec v2: prefix-searchable client-side encryption with a DEK/KEK hierarchy.
//!
//! Data   : "v2.<prefix_ct_hex>.<nonce_hex>.<suffix_ct_hex>"   (encrypted with the DEK;
//!           v2.0.0 values, with "|" as separator and no padding, can still be decrypted)
//! Slot   : "slot1|m=..,t=..,p=..|<salt_hex>|<nonce_hex>|<wrapped_dek_hex>"  (one per user)
//!
//! KEK = Argon2id(password, salt, secret)   -- `secret` is kept by the web server, NOT in the DB.
//! DEK = random 256-bit key, wrapped (AES-256-GCM-SIV) under the KEK, one copy per user.

use aes_gcm_siv::aead::{Aead, Payload};
use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
use argon2::{Config, ThreadMode, Variant, Version};
use rand::{rngs::OsRng, RngCore};
use wasm_bindgen::prelude::*;


const FORMAT: &str = "v2";
const SEP: char = '.'; // safe in wikitext and SMW annotations ('|' is not)
/// Suffix padding block (bytes). The padded plaintext length is a multiple of this value.
pub const DEFAULT_PAD_BLOCK: usize = 32;
const MAX_PAD_BLOCK: usize = 4096;
const SLOT_FORMAT: &str = "slot1";
const DET_NONCE: [u8; 12] = [0u8; 12]; // fixed nonce: deterministic prefix (RFC 8452 leaks equality only)
const MIN_SECRET_BYTES: usize = 16;

// ---------------------------------------------------------------- KDF parameters

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KdfParams { pub mem_kib: u32, pub iters: u32, pub lanes: u32 }

/// 64 MiB, 10 iterations, 4 lanes (the values reported in the article).
pub const KDF_DEFAULT: KdfParams = KdfParams { mem_kib: 65536, iters: 10, lanes: 4 };
/// Cheap parameters, ONLY for tests.
pub const KDF_FAST: KdfParams = KdfParams { mem_kib: 256, iters: 1, lanes: 1 };

impl KdfParams {
    fn to_field(self) -> String { format!("m={},t={},p={}", self.mem_kib, self.iters, self.lanes) }
    fn from_field(s: &str) -> Result<Self, String> {
        let bad = || "parametri KDF non validi".to_string();
        let v: Vec<&str> = s.split(',').collect();
        if v.len() != 3 { return Err(bad()); }
        let num = |p: &str, pre: &str| -> Result<u32, String> {
            p.strip_prefix(pre).ok_or_else(bad)?.parse::<u32>().map_err(|_| bad())
        };
        let k = KdfParams { mem_kib: num(v[0], "m=")?, iters: num(v[1], "t=")?, lanes: num(v[2], "p=")? };
        k.check()?;
        Ok(k)
    }
    /// Bounds protect the browser from a hostile slot asking for absurd memory/time.
    fn check(&self) -> Result<(), String> {
        if self.lanes < 1 || self.lanes > 16 { return Err("lanes fuori limite".into()); }
        if self.iters < 1 || self.iters > 50 { return Err("iterazioni fuori limite".into()); }
        if self.mem_kib < 8 * self.lanes || self.mem_kib > 262_144 { return Err("memoria fuori limite".into()); }
        Ok(())
    }
}

fn hex_dec(s: &str, what: &str) -> Result<Vec<u8>, String> {
    hex::decode(s).map_err(|_| format!("{what} non esadecimale"))
}

fn derive_kek(pwd: &str, salt: &[u8], secret: &[u8], p: &KdfParams) -> Result<[u8; 32], String> {
    if salt.len() < 16 { return Err("salt troppo corto (min 16 byte)".into()); }
    if secret.len() < MIN_SECRET_BYTES { return Err("segreto del server troppo corto (min 16 byte)".into()); }
    p.check()?;
    let cfg = Config {
        variant: Variant::Argon2id, version: Version::Version13,
        mem_cost: p.mem_kib, time_cost: p.iters, lanes: p.lanes,
        thread_mode: ThreadMode::Sequential,
        secret,            // the server-side secret ("pepper"), Argon2 input K
        ad: &[], hash_length: 32,
    };
    let raw = argon2::hash_raw(pwd.as_bytes(), salt, &cfg).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

// ---------------------------------------------------------------- DEK, secret, slots

pub fn generate_dek_core() -> String { let mut k = [0u8; 32]; OsRng.fill_bytes(&mut k); hex::encode(k) }
pub fn generate_secret_core() -> String { let mut k = [0u8; 32]; OsRng.fill_bytes(&mut k); hex::encode(k) }

fn slot_aad(user_id: &str, params: &str, salt_hex: &str) -> Vec<u8> {
    format!("{SLOT_FORMAT}|{user_id}|{params}|{salt_hex}").into_bytes()
}

pub fn create_slot_with(pwd: &str, secret_hex: &str, user_id: &str, dek_hex: &str, p: &KdfParams) -> Result<String, String> {
    let secret = hex_dec(secret_hex, "segreto")?;
    let dek = hex_dec(dek_hex, "DEK")?;
    if dek.len() != 32 { return Err("la DEK deve essere di 32 byte".into()); }
    let mut salt = [0u8; 16]; OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12]; OsRng.fill_bytes(&mut nonce);
    let kek = derive_kek(pwd, &salt, &secret, p)?;
    let c = Aes256GcmSiv::new_from_slice(&kek).map_err(|_| "chiave non valida".to_string())?;
    let (params, salt_hex) = ((*p).to_field(), hex::encode(salt));
    let ct = c.encrypt(Nonce::from_slice(&nonce), Payload { msg: &dek, aad: &slot_aad(user_id, &params, &salt_hex) })
        .map_err(|_| "cifratura dello slot fallita".to_string())?;
    Ok(format!("{SLOT_FORMAT}|{params}|{salt_hex}|{}|{}", hex::encode(nonce), hex::encode(ct)))
}

pub fn open_slot_core(pwd: &str, secret_hex: &str, user_id: &str, slot: &str) -> Result<String, String> {
    let wrong = || "password errata, segreto errato o slot alterato".to_string();
    let parts: Vec<&str> = slot.split('|').collect();
    if parts.len() != 5 || parts[0] != SLOT_FORMAT { return Err("formato dello slot non riconosciuto".into()); }
    let params = KdfParams::from_field(parts[1])?;
    let salt = hex_dec(parts[2], "salt")?;
    let nonce = hex_dec(parts[3], "nonce")?;
    let ct = hex_dec(parts[4], "slot")?;
    if nonce.len() != 12 { return Err("nonce di lunghezza errata".into()); }
    let secret = hex_dec(secret_hex, "segreto")?;
    let kek = derive_kek(pwd, &salt, &secret, &params)?;
    let c = Aes256GcmSiv::new_from_slice(&kek).map_err(|_| "chiave non valida".to_string())?;
    let dek = c.decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: &slot_aad(user_id, parts[1], parts[2]) })
        .map_err(|_| wrong())?;
    if dek.len() != 32 { return Err(wrong()); }
    Ok(hex::encode(dek))
}

pub fn change_password_with(old: &str, new: &str, secret_hex: &str, user_id: &str, slot: &str, p: &KdfParams) -> Result<String, String> {
    let dek = open_slot_core(old, secret_hex, user_id, slot)?;
    create_slot_with(new, secret_hex, user_id, &dek, p)
}

pub fn rotate_secret_with(pwd: &str, old_secret: &str, new_secret: &str, user_id: &str, slot: &str, p: &KdfParams) -> Result<String, String> {
    let dek = open_slot_core(pwd, old_secret, user_id, slot)?;
    create_slot_with(pwd, new_secret, user_id, &dek, p)
}

// ---------------------------------------------------------------- data encryption (key = DEK, hex)

fn cipher(key_hex: &str) -> Result<Aes256GcmSiv, String> {
    let k = hex_dec(key_hex, "chiave")?;
    if k.len() != 32 { return Err("la chiave deve essere di 32 byte".into()); }
    Aes256GcmSiv::new_from_slice(&k).map_err(|_| "chiave non valida".to_string())
}

/// Splits after `pref_len` Unicode characters (never inside a UTF-8 sequence).
fn split_chars(text: &str, pref_len: usize) -> (&str, &str) {
    let idx = text.char_indices().nth(pref_len).map_or(text.len(), |(i, _)| i);
    text.split_at(idx)
}

fn aad_prefix(field: &str) -> Vec<u8> { format!("{FORMAT}|prefix|{field}").into_bytes() }
fn aad_suffix(field: &str, prefix_ct: &[u8]) -> Vec<u8> {
    let mut a = format!("{FORMAT}|suffix|{field}|").into_bytes();
    a.extend_from_slice(prefix_ct); // binds the suffix to its own prefix: no splicing
    a
}

/// ISO/IEC 7816-4 padding: append 0x80, then zeros up to a multiple of `block`.
/// Always applied (at least the marker), so an empty value is as long as one block.
fn pad(msg: &[u8], block: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(msg.len() + block);
    v.extend_from_slice(msg);
    v.push(0x80);
    let target = v.len().div_ceil(block) * block;
    v.resize(target, 0);
    v
}

fn unpad(mut v: Vec<u8>) -> Result<Vec<u8>, String> {
    while v.last() == Some(&0) { v.pop(); }
    if v.pop() != Some(0x80) { return Err("padding non valido".into()); }
    Ok(v)
}

/// Encrypts `text`. The first `pref_len` characters are encrypted deterministically (searchable);
/// the rest is padded to a multiple of `pad_block` bytes and encrypted with a fresh random nonce.
pub fn encrypt_padded_core(key_hex: &str, text: &str, pref_len: usize, field: &str, pad_block: usize) -> Result<String, String> {
    if pad_block == 0 || pad_block > MAX_PAD_BLOCK { return Err("pad_block fuori limite (1..4096)".into()); }
    let c = cipher(key_hex)?;
    let (p, s) = split_chars(text, pref_len);
    let pct = c.encrypt(Nonce::from_slice(&DET_NONCE), Payload { msg: p.as_bytes(), aad: &aad_prefix(field) })
        .map_err(|_| "cifratura prefisso fallita".to_string())?;
    let mut nonce = [0u8; 12]; OsRng.fill_bytes(&mut nonce);
    let sct = c.encrypt(Nonce::from_slice(&nonce), Payload { msg: &pad(s.as_bytes(), pad_block), aad: &aad_suffix(field, &pct) })
        .map_err(|_| "cifratura suffisso fallita".to_string())?;
    Ok(format!("{FORMAT}{SEP}{}{SEP}{}{SEP}{}", hex::encode(&pct), hex::encode(nonce), hex::encode(&sct)))
}

pub fn encrypt_core(key_hex: &str, text: &str, pref_len: usize, field: &str) -> Result<String, String> {
    encrypt_padded_core(key_hex, text, pref_len, field, DEFAULT_PAD_BLOCK)
}

/// Beginning of the ciphertext of `prefix`, for `LIKE 'token%'` queries.
/// `max_chars` > 0 truncates the token (e.g. 40 for SMW Text properties); 0 = no limit.
pub fn search_token_core(key_hex: &str, prefix: &str, pref_len: usize, field: &str, max_chars: usize) -> Result<String, String> {
    let c = cipher(key_hex)?;
    let (p, _) = split_chars(prefix, pref_len);
    let pct = c.encrypt(Nonce::from_slice(&DET_NONCE), Payload { msg: p.as_bytes(), aad: &aad_prefix(field) })
        .map_err(|_| "cifratura prefisso fallita".to_string())?;
    let mut token = format!("{FORMAT}{SEP}{}{SEP}", hex::encode(pct));
    if max_chars > 0 && token.len() > max_chars { token.truncate(max_chars); } // ASCII only
    Ok(token)
}

pub fn decrypt_core(key_hex: &str, ct: &str, field: &str) -> Result<String, String> {
    // Values written by v2.0.0 use '|' as separator and have an unpadded suffix: still readable.
    let legacy = ct.contains('|');
    let parts: Vec<&str> = ct.split(if legacy { '|' } else { SEP }).collect();
    if parts.len() != 4 || parts[0] != FORMAT { return Err("formato del cifrato non riconosciuto".into()); }
    let pct = hex_dec(parts[1], "prefisso")?;
    let nonce = hex_dec(parts[2], "nonce")?;
    let sct = hex_dec(parts[3], "suffisso")?;
    if nonce.len() != 12 { return Err("nonce di lunghezza errata".into()); }
    let c = cipher(key_hex)?;
    let p = c.decrypt(Nonce::from_slice(&DET_NONCE), Payload { msg: &pct, aad: &aad_prefix(field) })
        .map_err(|_| "chiave errata o dati alterati".to_string())?;
    let s = c.decrypt(Nonce::from_slice(&nonce), Payload { msg: &sct, aad: &aad_suffix(field, &pct) })
        .map_err(|_| "chiave errata o dati alterati".to_string())?;
    let mut out = String::from_utf8(p).map_err(|_| "UTF-8 non valido".to_string())?;
    let s = if legacy { s } else { unpad(s)? };
    out.push_str(&String::from_utf8(s).map_err(|_| "UTF-8 non valido".to_string())?);
    Ok(out)
}

/// Re-encrypts one value under a new DEK (used when a user is revoked).
pub fn reencrypt_core(old_key: &str, new_key: &str, ct: &str, pref_len: usize, field: &str, pad_block: usize) -> Result<String, String> {
    let plain = decrypt_core(old_key, ct, field)?;
    encrypt_padded_core(new_key, &plain, pref_len, field, pad_block)
}

// ---------------------------------------------------------------- search normalisation

/// Normalisation for search terms, after the accent-removal rule of CirrusSearch (MediaWiki):
/// NFKD, upper case, lower case, remove combining marks, NFC, then `_ - ' ’ ʼ` and all white
/// space are removed ("De Luca", "De-Luca" and "D'Angelo" become "deluca", "deluca", "dangelo").
/// (CirrusSearch uses NFD and turns the separators into spaces; NFKD also folds ligatures and
/// full-width letters. Removing the spaces is our choice: only the search label is affected.)
/// The JavaScript twin is `normalizeSearchJS`: the two must return the same string.
/// It is meant for search labels and for filtering decrypted values, NOT for the stored text.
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

const TAG_KEY_LABEL: &[u8] = b"client-encdec tag v1";
pub const MAX_TAG_BITS: usize = 32;

/// Search label for bucketed prefix search: the first `bits` bits of
/// HMAC-SHA256(K_tag, field || 0x00 || prefix), as lowercase hex of ceil(bits/4) digits, where
/// K_tag = HMAC-SHA256(DEK, "client-encdec tag v1") and prefix = the first `pref_len` characters of
/// `normalize_search_core(term)`. The label is kept in a separate column; the encrypted value stays
/// randomised (`pref_len = 0` in `encrypt_core`). Several prefixes share a label, so the server returns
/// a few more rows than needed and the client discards them after decrypting.
pub fn search_tag_core(key_hex: &str, term: &str, pref_len: usize, field: &str, bits: usize) -> Result<String, String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    if bits == 0 || bits > MAX_TAG_BITS { return Err("bits fuori limite (1..=32)".into()); }
    let key = hex_dec(key_hex, "chiave")?;
    if key.len() != 32 { return Err("la chiave deve essere di 32 byte".into()); }
    let mut kmac = <Hmac<Sha256> as Mac>::new_from_slice(&key).map_err(|e| e.to_string())?;
    kmac.update(TAG_KEY_LABEL);
    let k_tag = kmac.finalize().into_bytes();
    let prefix: String = normalize_search_core(term).chars().take(pref_len).collect();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&k_tag).map_err(|e| e.to_string())?;
    mac.update(field.as_bytes());
    mac.update(&[0u8]);
    mac.update(prefix.as_bytes());
    let out = mac.finalize().into_bytes();
    let v = u32::from_be_bytes([out[0], out[1], out[2], out[3]]) >> (32 - bits);
    Ok(format!("{:0width$x}", v, width = bits.div_ceil(4)))
}

// ---------------------------------------------------------------- WASM bindings (errors -> JS exceptions)

fn js<T>(r: Result<T, String>) -> Result<T, JsError> { r.map_err(|e| JsError::new(&e)) }

#[wasm_bindgen] pub fn generateDek() -> String { generate_dek_core() }
#[wasm_bindgen] pub fn generateSecret() -> String { generate_secret_core() }
#[wasm_bindgen] pub fn createSlot(password: &str, secret: &str, userId: &str, dek: &str) -> Result<String, JsError> { js(create_slot_with(password, secret, userId, dek, &KDF_DEFAULT)) }
#[wasm_bindgen] pub fn openSlot(password: &str, secret: &str, userId: &str, slot: &str) -> Result<String, JsError> { js(open_slot_core(password, secret, userId, slot)) }
#[wasm_bindgen] pub fn changePassword(oldPassword: &str, newPassword: &str, secret: &str, userId: &str, slot: &str) -> Result<String, JsError> { js(change_password_with(oldPassword, newPassword, secret, userId, slot, &KDF_DEFAULT)) }
#[wasm_bindgen] pub fn rotateSecret(password: &str, oldSecret: &str, newSecret: &str, userId: &str, slot: &str) -> Result<String, JsError> { js(rotate_secret_with(password, oldSecret, newSecret, userId, slot, &KDF_DEFAULT)) }
#[wasm_bindgen] pub fn encryptText(key: &str, text: &str, prefLen: usize, field: &str, padBlock: Option<usize>) -> Result<String, JsError> { js(encrypt_padded_core(key, text, prefLen, field, padBlock.unwrap_or(DEFAULT_PAD_BLOCK))) }
#[wasm_bindgen] pub fn searchToken(key: &str, prefix: &str, prefLen: usize, field: &str, maxChars: Option<usize>) -> Result<String, JsError> { js(search_token_core(key, prefix, prefLen, field, maxChars.unwrap_or(0))) }
#[wasm_bindgen] pub fn decryptText(key: &str, ct: &str, field: &str) -> Result<String, JsError> { js(decrypt_core(key, ct, field)) }
#[wasm_bindgen] pub fn normalizeSearch(text: &str) -> String { normalize_search_core(text) }
#[wasm_bindgen] pub fn searchTag(key: &str, term: &str, prefLen: usize, field: &str, bits: usize) -> Result<String, JsError> { js(search_tag_core(key, term, prefLen, field, bits)) }
#[wasm_bindgen] pub fn reencryptText(oldKey: &str, newKey: &str, ct: &str, prefLen: usize, field: &str, padBlock: Option<usize>) -> Result<String, JsError> { js(reencrypt_core(oldKey, newKey, ct, prefLen, field, padBlock.unwrap_or(DEFAULT_PAD_BLOCK))) }
