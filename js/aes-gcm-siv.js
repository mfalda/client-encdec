// Pure JavaScript reference implementation of AES-256-GCM-SIV (RFC 8452) and
// client-encdec v3 format (HKDF-SHA256 subkeys, canonical AAD with record_id binding).
// Used both as a cross-check twin and as a pure-JS benchmark baseline.

const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]);

const RCON = new Uint8Array([0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]);

function xtime(x) {
  return ((x << 1) ^ ((x & 0x80) ? 0x1b : 0)) & 0xff;
}

export function aes256ExpandKey(key32) {
  const rk = new Uint8Array(240);
  rk.set(key32);
  let i = 32;
  let rconIdx = 1;
  const temp = new Uint8Array(4);
  while (i < 240) {
    temp[0] = rk[i - 4];
    temp[1] = rk[i - 3];
    temp[2] = rk[i - 2];
    temp[3] = rk[i - 1];
    if (i % 32 === 0) {
      const t = temp[0];
      temp[0] = SBOX[temp[1]] ^ RCON[rconIdx++];
      temp[1] = SBOX[temp[2]];
      temp[2] = SBOX[temp[3]];
      temp[3] = SBOX[t];
    } else if (i % 32 === 16) {
      temp[0] = SBOX[temp[0]];
      temp[1] = SBOX[temp[1]];
      temp[2] = SBOX[temp[2]];
      temp[3] = SBOX[temp[3]];
    }
    rk[i]     = rk[i - 32] ^ temp[0];
    rk[i + 1] = rk[i - 31] ^ temp[1];
    rk[i + 2] = rk[i - 30] ^ temp[2];
    rk[i + 3] = rk[i - 29] ^ temp[3];
    i += 4;
  }
  return rk;
}

export function aes256EncryptBlock(rk, block16, out16) {
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = block16[i] ^ rk[i];
  const t = new Uint8Array(16);

  for (let round = 1; round <= 14; round++) {
    const ro = round * 16;
    t[0]  = SBOX[s[0]];  t[1]  = SBOX[s[5]];  t[2]  = SBOX[s[10]]; t[3]  = SBOX[s[15]];
    t[4]  = SBOX[s[4]];  t[5]  = SBOX[s[9]];  t[6]  = SBOX[s[14]]; t[7]  = SBOX[s[3]];
    t[8]  = SBOX[s[8]];  t[9]  = SBOX[s[13]]; t[10] = SBOX[s[2]];  t[11] = SBOX[s[7]];
    t[12] = SBOX[s[12]]; t[13] = SBOX[s[1]];  t[14] = SBOX[s[6]];  t[15] = SBOX[s[11]];

    if (round < 14) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = t[c], a1 = t[c + 1], a2 = t[c + 2], a3 = t[c + 3];
        const tm = a0 ^ a1 ^ a2 ^ a3;
        s[c]     = a0 ^ tm ^ xtime(a0 ^ a1) ^ rk[ro + c];
        s[c + 1] = a1 ^ tm ^ xtime(a1 ^ a2) ^ rk[ro + c + 1];
        s[c + 2] = a2 ^ tm ^ xtime(a2 ^ a3) ^ rk[ro + c + 2];
        s[c + 3] = a3 ^ tm ^ xtime(a3 ^ a0) ^ rk[ro + c + 3];
      }
    } else {
      for (let i = 0; i < 16; i++) out16[i] = t[i] ^ rk[ro + i];
    }
  }
}

function bytesToBigIntLE(b16) {
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(b16[i]);
  }
  return v;
}

function bigIntToBytesLE(v, out16) {
  for (let i = 0; i < 16; i++) {
    out16[i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

const POLY_MOD = (1n << 128n) | (1n << 127n) | (1n << 126n) | (1n << 121n) | 1n;
const MASK_128 = (1n << 128n) - 1n;

function polyvalMulXInv128(h) {
  let v = h;
  for (let i = 0; i < 128; i++) {
    if (v & 1n) v ^= POLY_MOD;
    v >>= 1n;
  }
  return v;
}

function gfMul(a, b) {
  let p = 0n;
  let x = a;
  let y = b;
  for (let i = 0; i < 128; i++) {
    if (y & 1n) p ^= x;
    y >>= 1n;
    const carry = x & (1n << 127n);
    x = (x << 1n) & MASK_128;
    if (carry) x ^= (1n << 127n) | (1n << 126n) | (1n << 121n) | 1n;
  }
  return p;
}

function polyval(authKey16, aad, msg, out16) {
  const h = polyvalMulXInv128(bytesToBigIntLE(authKey16));
  let s = 0n;
  const blk = new Uint8Array(16);

  for (let off = 0; off < aad.length; off += 16) {
    blk.fill(0);
    blk.set(aad.subarray(off, Math.min(off + 16, aad.length)));
    s = gfMul(s ^ bytesToBigIntLE(blk), h);
  }
  for (let off = 0; off < msg.length; off += 16) {
    blk.fill(0);
    blk.set(msg.subarray(off, Math.min(off + 16, msg.length)));
    s = gfMul(s ^ bytesToBigIntLE(blk), h);
  }
  const lenBlk = new Uint8Array(16);
  const dv = new DataView(lenBlk.buffer);
  dv.setBigUint64(0, BigInt(aad.length) * 8n, true);
  dv.setBigUint64(8, BigInt(msg.length) * 8n, true);
  s = gfMul(s ^ bytesToBigIntLE(lenBlk), h);
  bigIntToBytesLE(s, out16);
}

function deriveGcmSivKeys(masterRk, nonce12) {
  const authKey = new Uint8Array(16);
  const encKey = new Uint8Array(32);
  const inBlk = new Uint8Array(16);
  const outBlk = new Uint8Array(16);
  inBlk.set(nonce12, 4);

  for (let i = 0; i < 6; i++) {
    inBlk[0] = i; inBlk[1] = 0; inBlk[2] = 0; inBlk[3] = 0;
    aes256EncryptBlock(masterRk, inBlk, outBlk);
    if (i < 2) authKey.set(outBlk.subarray(0, 8), i * 8);
    else encKey.set(outBlk.subarray(0, 8), (i - 2) * 8);
  }
  return { authKey, encRk: aes256ExpandKey(encKey) };
}

function aesCtr(encRk, tag16, input) {
  const out = new Uint8Array(input.length);
  const ctr = new Uint8Array(tag16);
  ctr[15] |= 0x80;
  const ks = new Uint8Array(16);
  const dv = new DataView(ctr.buffer);
  let c32 = dv.getUint32(0, true);

  for (let off = 0; off < input.length; off += 16) {
    dv.setUint32(0, c32 >>> 0, true);
    c32 = (c32 + 1) >>> 0;
    aes256EncryptBlock(encRk, ctr, ks);
    const rem = Math.min(16, input.length - off);
    for (let j = 0; j < rem; j++) out[off + j] = input[off + j] ^ ks[j];
  }
  return out;
}

export function gcmSivEncrypt(masterRk, nonce12, aad, plaintext) {
  const { authKey, encRk } = deriveGcmSivKeys(masterRk, nonce12);
  const s = new Uint8Array(16);
  polyval(authKey, aad, plaintext, s);
  for (let i = 0; i < 12; i++) s[i] ^= nonce12[i];
  s[15] &= 0x7f;
  const tag = new Uint8Array(16);
  aes256EncryptBlock(encRk, s, tag);
  const ct = aesCtr(encRk, tag, plaintext);
  const res = new Uint8Array(ct.length + 16);
  res.set(ct, 0);
  res.set(tag, ct.length);
  return res;
}

export function gcmSivDecrypt(masterRk, nonce12, aad, ciphertextWithTag) {
  if (ciphertextWithTag.length < 16) throw new Error("ciphertext too short");
  const { authKey, encRk } = deriveGcmSivKeys(masterRk, nonce12);
  const ctLen = ciphertextWithTag.length - 16;
  const ct = ciphertextWithTag.subarray(0, ctLen);
  const tag = ciphertextWithTag.subarray(ctLen);
  const pt = aesCtr(encRk, tag, ct);
  const s = new Uint8Array(16);
  polyval(authKey, aad, pt, s);
  for (let i = 0; i < 12; i++) s[i] ^= nonce12[i];
  s[15] &= 0x7f;
  const expectedTag = new Uint8Array(16);
  aes256EncryptBlock(encRk, s, expectedTag);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= tag[i] ^ expectedTag[i];
  if (diff !== 0) throw new Error("wrong key or tampered data");
  return pt;
}

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });
const DET_NONCE = new Uint8Array(12);

export function hexEncode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}

export function hexDecode(hex) {
  if (hex.length % 2 !== 0) throw new Error("invalid hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) throw new Error("invalid hex");
    out[i] = v;
  }
  return out;
}

function encodeAad(parts) {
  const bufs = parts.map((p) => (typeof p === "string" ? te.encode(p) : p));
  let total = 0;
  for (const b of bufs) total += 4 + b.length;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  let off = 0;
  for (const b of bufs) {
    dv.setUint32(off, b.length, false);
    off += 4;
    out.set(b, off);
    off += b.length;
  }
  return out;
}

function splitChars(text, prefLen) {
  const chars = Array.from(text);
  return [chars.slice(0, prefLen).join(""), chars.slice(prefLen).join("")];
}

// HKDF-SHA256 Expand (1 block = 32 bytes: HMAC-SHA256(PRK, info || 0x01)) via SubtleCrypto
async function hmacSha256(keyBytes, dataBytes) {
  const ck = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", ck, dataBytes));
}

export async function hkdfExpand32(prk32, infoStr) {
  const info = te.encode(infoStr);
  const input = new Uint8Array(info.length + 1);
  input.set(info, 0);
  input[info.length] = 0x01;
  return hmacSha256(prk32, input);
}

// Search normalisation, identical to `normalize_search_core` in Rust
export function normalizeSearchJS(text) {
  return text.normalize("NFKD").toUpperCase().toLowerCase()
    .replace(/\p{M}/gu, "").normalize("NFC")
    .replace(/[_\-'’ʼ]|\p{White_Space}/gu, "");
}

// Search label (v3): HKDF-Expand(DEK, "client-encdec v3 tag") + canonical AAD input
export async function searchTagJS(keyHex, term, prefLen, field, bits) {
  if (!Number.isInteger(bits) || bits < 1 || bits > 32) throw new Error("bits out of bounds (1..=32)");
  const key = hexDecode(keyHex);
  if (key.length !== 32) throw new Error("DEK must be 32 bytes");
  const kTag = await hkdfExpand32(key, "client-encdec v3 tag");
  const prefix = Array.from(normalizeSearchJS(term)).slice(0, prefLen).join("");
  const msg = encodeAad(["v3", "tag", field, prefix]);
  const out = await hmacSha256(kTag, msg);
  const v = (((out[0] << 24) | (out[1] << 16) | (out[2] << 8) | out[3]) >>> 0) >>> (32 - bits);
  return v.toString(16).padStart(Math.ceil(bits / 4), "0");
}

export const DEFAULT_PAD_BLOCK = 32;
const MAX_PAD_BLOCK = 4096;

function pad(bytes, block) {
  const target = Math.ceil((bytes.length + 1) / block) * block;
  const out = new Uint8Array(target);
  out.set(bytes, 0);
  out[bytes.length] = 0x80;
  return out;
}

function unpad(bytes) {
  let n = bytes.length;
  while (n > 0 && bytes[n - 1] === 0) n--;
  if (n === 0 || bytes[n - 1] !== 0x80) throw new Error("invalid padding");
  return bytes.subarray(0, n - 1);
}

// Deterministic prefix plaintext padded to one fixed block of 4 * prefLen + 1 bytes (a prefix of
// prefLen characters has at most 4 * prefLen UTF-8 bytes), so that all prefix ciphertexts have the
// same length. Mirrors `pad_prefix` in src/lib.rs.
const MAX_PREF_LEN = MAX_PAD_BLOCK / 4;
function padPrefix(p, prefLen) {
  return pad(te.encode(p), 4 * prefLen + 1);
}

// Prefixes written before padding was introduced carry no 0x80 terminator (or are not valid UTF-8
// once "unpadded") and are read as they are, so that reencryption can migrate them.
function decodePrefix(bytes) {
  try {
    return td.decode(unpad(bytes));
  } catch {
    return td.decode(bytes);
  }
}

export async function deriveSubkeysJS(keyHex) {
  const key = hexDecode(keyHex);
  if (key.length !== 32) throw new Error("DEK must be 32 bytes");
  const [kPref, kSuff] = await Promise.all([
    hkdfExpand32(key, "client-encdec v3 prefix"),
    hkdfExpand32(key, "client-encdec v3 suffix"),
  ]);
  return { rkPref: aes256ExpandKey(kPref), rkSuff: aes256ExpandKey(kSuff) };
}

function requireRecordId(recordId) {
  if (typeof recordId !== "string" || recordId.length === 0) {
    throw new Error("record_id must not be empty: it binds each ciphertext to its row");
  }
}

export async function encryptTextJS(keyHex, text, prefLen, field, recordId, padBlock = DEFAULT_PAD_BLOCK) {
  if (!Number.isInteger(padBlock) || padBlock < 1 || padBlock > MAX_PAD_BLOCK) {
    throw new Error("pad_block out of bounds (1..=4096)");
  }
  const { rkPref, rkSuff } = await deriveSubkeysJS(keyHex);
  return encryptTextWithExpandedJS(rkPref, rkSuff, text, prefLen, field, recordId, padBlock);
}

export function encryptTextWithExpandedJS(rkPref, rkSuff, text, prefLen, field, recordId, padBlock = DEFAULT_PAD_BLOCK) {
  requireRecordId(recordId);
  let pct = new Uint8Array(0);
  let suffixPlain = text;
  if (prefLen > MAX_PREF_LEN) throw new Error("pref_len out of bounds (0..=1024)");
  if (prefLen > 0) {
    const [p, s] = splitChars(text, prefLen);
    pct = gcmSivEncrypt(rkPref, DET_NONCE, encodeAad(["v3", "prefix", field]), padPrefix(p, prefLen));
    suffixPlain = s;
  }
  const nonce = new Uint8Array(12);
  globalThis.crypto.getRandomValues(nonce);
  const sct = gcmSivEncrypt(
    rkSuff,
    nonce,
    encodeAad(["v3", "suffix", field, recordId, pct]),
    pad(te.encode(suffixPlain), padBlock)
  );
  return `v3.${hexEncode(pct)}.${hexEncode(nonce)}.${hexEncode(sct)}`;
}

export async function decryptTextJS(keyHex, ct, field, recordId) {
  const { rkPref, rkSuff } = await deriveSubkeysJS(keyHex);
  return decryptTextWithExpandedJS(rkPref, rkSuff, ct, field, recordId);
}

export function decryptTextWithExpandedJS(rkPref, rkSuff, ct, field, recordId) {
  requireRecordId(recordId);
  const parts = ct.split(".");
  if (parts.length !== 4 || parts[0] !== "v3") throw new Error("unrecognized ciphertext format");
  const pct = parts[1].length ? hexDecode(parts[1]) : new Uint8Array(0);
  const nonce = hexDecode(parts[2]);
  const sct = hexDecode(parts[3]);
  if (nonce.length !== 12) throw new Error("invalid nonce length");
  const p = pct.length ? decodePrefix(gcmSivDecrypt(rkPref, DET_NONCE, encodeAad(["v3", "prefix", field]), pct)) : "";
  const s = td.decode(unpad(gcmSivDecrypt(rkSuff, nonce, encodeAad(["v3", "suffix", field, recordId, pct]), sct)));
  return p + s;
}
