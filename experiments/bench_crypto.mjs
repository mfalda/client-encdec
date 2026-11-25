// Comprehensive reproducible benchmark for client-encdec v3.0:
// Compares:
//   1. Web Crypto API (SubtleCrypto AES-256-GCM, native hardware AES-NI / ARMv8)
//   2. Rust/WASM client-encdec v3.0 (AES-256-GCM-SIV, prefLen=0 single-AEAD & prefLen=3 dual-AEAD)
//   3. @noble/ciphers (audited pure-JS AES-256-GCM-SIV) [if installed in experiments/node_modules]
//   4. Reference pure-JS AES-256-GCM-SIV (js/aes-gcm-siv.js)
// Also measures:
//   - Payload scaling (16 B name, 256 B note, 4096 B clinical text)
//   - Realistic bucket-search decryption (555 and 1567 rows x 2 columns)
//   - Local encrypted search index (Mode 3: 20,000 patients bulk decrypt + encryptIndexBlob + 1,000 queries)
//   - Argon2id key derivation (64 MiB, t=10, p=4) and X25519 revocation re-wrap for 100 staff
//
// Run with: node experiments/bench_crypto.mjs

import fs from "node:fs";
import os from "node:os";
import { performance } from "node:perf_hooks";
import {
  initSync,
  generateDek,
  generateSecret,
  deriveUserPepper,
  createUserIdentity,
  wrapDekForUser,
  openUserSlot,
  encryptText,
  decryptText,
  normalizeSearch,
  searchTag,
  encryptIndexBlob,
  decryptIndexBlob,
} from "../pkg/client_encdec.js";
import {
  deriveSubkeysJS,
  encryptTextWithExpandedJS,
  decryptTextWithExpandedJS,
  hexDecode,
  hexEncode,
} from "../js/aes-gcm-siv.js";
import { LocalEncryptedIndex } from "../js/local-index.js";

// Try to load audited @noble/ciphers if installed
let nobleGcmSiv = null;
try {
  const mod = await import("./node_modules/@noble/ciphers/aes.js");
  nobleGcmSiv = mod.gcmsiv;
} catch {
  try {
    const mod = await import("@noble/ciphers/aes");
    nobleGcmSiv = mod.gcmsiv;
  } catch {
    nobleGcmSiv = null;
  }
}

const wasmBytes = fs.readFileSync(new URL("../pkg/client_encdec_bg.wasm", import.meta.url));
initSync(wasmBytes);

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

function quantile(sorted, q) {
  const pos = (sorted.length - 1) * q;
  const base = Math.floor(pos);
  const rest = pos - base;
  return sorted[base + 1] !== undefined
    ? sorted[base] + rest * (sorted[base + 1] - sorted[base])
    : sorted[base];
}

function summarize(samples) {
  const s = [...samples].sort((a, b) => a - b);
  return {
    median: quantile(s, 0.5),
    q25: quantile(s, 0.25),
    q75: quantile(s, 0.75),
    mean: s.reduce((a, b) => a + b, 0) / s.length,
    min: s[0],
    max: s[s.length - 1],
    runs: s.length,
  };
}

function padIso(bytes, block = 32) {
  const target = Math.ceil((bytes.length + 1) / block) * block;
  const out = new Uint8Array(target);
  out.set(bytes, 0);
  out[bytes.length] = 0x80;
  return out;
}

function unpadIso(bytes) {
  let n = bytes.length;
  while (n > 0 && bytes[n - 1] === 0) n--;
  if (n === 0 || bytes[n - 1] !== 0x80) throw new Error("invalid padding");
  return bytes.subarray(0, n - 1);
}

// Web Crypto API AES-256-GCM helper (native hardware acceleration, random 96-bit nonce, AAD, ISO padding)
// Uses fast native Buffer hex serialization so JS string parsing does not penalize large payloads.
const fastHexEnc = (u8) => Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString("hex");
const fastHexDec = (s) => Uint8Array.from(Buffer.from(s, "hex"));

async function makeWebCryptoHelper(dekHex) {
  const rawKey = fastHexDec(dekHex);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
  return {
    async encDec(text, field, recId) {
      const nonce = new Uint8Array(12);
      crypto.getRandomValues(nonce);
      const aad = te.encode(`wc|${field}|${recId}`);
      const pt = padIso(te.encode(text), 32);
      const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, cryptoKey, pt);
      const hex = `wc..${fastHexEnc(nonce)}.${fastHexEnc(new Uint8Array(ctBuf))}`;
      const parts = hex.split(".");
      const n2 = fastHexDec(parts[2]);
      const c2 = fastHexDec(parts[3]);
      const decBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: n2, additionalData: aad }, cryptoKey, c2);
      return td.decode(unpadIso(new Uint8Array(decBuf)));
    },
    async decryptOnly(hex, field, recId) {
      const parts = hex.split(".");
      const n2 = fastHexDec(parts[2]);
      const c2 = fastHexDec(parts[3]);
      const aad = te.encode(`wc|${field}|${recId}`);
      const decBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: n2, additionalData: aad }, cryptoKey, c2);
      return td.decode(unpadIso(new Uint8Array(decBuf)));
    },
    async encryptOnly(text, field, recId) {
      const nonce = new Uint8Array(12);
      crypto.getRandomValues(nonce);
      const aad = te.encode(`wc|${field}|${recId}`);
      const pt = padIso(te.encode(text), 32);
      const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, cryptoKey, pt);
      return `wc..${fastHexEnc(nonce)}.${fastHexEnc(new Uint8Array(ctBuf))}`;
    },
    async encryptBlob(plaintextStr, aadStr) {
      const nonce = new Uint8Array(12);
      crypto.getRandomValues(nonce);
      const aad = te.encode(aadStr);
      const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, cryptoKey, te.encode(plaintextStr));
      return { nonce, ct: new Uint8Array(ctBuf) };
    },
    async decryptBlob(blobObj, aadStr) {
      const aad = te.encode(aadStr);
      const decBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blobObj.nonce, additionalData: aad }, cryptoKey, blobObj.ct);
      return td.decode(new Uint8Array(decBuf));
    },
  };
}

// @noble/ciphers AES-256-GCM-SIV helper (audited pure JS, native hex serialization)
function makeNobleHelper(dekHex) {
  if (!nobleGcmSiv) return null;
  const key = fastHexDec(dekHex);
  return {
    encDec(text, field, recId) {
      const nonce = new Uint8Array(12);
      crypto.getRandomValues(nonce);
      const aad = te.encode(`nb|${field}|${recId}`);
      const pt = padIso(te.encode(text), 32);
      const ct = nobleGcmSiv(key, nonce, aad).encrypt(pt);
      const hex = `nb..${fastHexEnc(nonce)}.${fastHexEnc(ct)}`;
      const parts = hex.split(".");
      const dec = nobleGcmSiv(key, fastHexDec(parts[2]), aad).decrypt(fastHexDec(parts[3]));
      return td.decode(unpadIso(dec));
    },
  };
}

const dek = generateDek();
const { rkPref, rkSuff } = await deriveSubkeysJS(dek);
const wc = await makeWebCryptoHelper(dek);
const noble = makeNobleHelper(dek);

const firstNames = [
  "James", "Robert", "John", "Michael", "David", "William", "Richard", "Joseph", "Thomas", "Christopher",
  "Mary", "Patricia", "Jennifer", "Linda", "Elizabeth", "Barbara", "Susan", "Jessica", "Sarah", "Karen",
  "Marco", "Giulia", "Alessandro", "Francesca", "Matteo", "Chiara", "Lorenzo", "Elena", "Andrea", "Sara",
];
const lastNames = [
  "Smith", "Johnson", "Williams", "Jones", "Brown", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez",
  "Rossi", "Russo", "Ferrari", "Esposito", "Bianchi", "Romano", "Colombo", "Ricci", "Marino", "Greco",
];

function makeNames(n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    out.push(`${firstNames[i % firstNames.length]} ${lastNames[(i * 7) % lastNames.length]}`);
  }
  return out;
}

const REPS = 30;
const BATCH_SIZES = [50, 100, 150, 200, 250, 1000];

// Warm-up JIT & WASM
for (let i = 0; i < 50; i++) {
  const ct = encryptText(dek, "Mario Rossi", 3, "name", `w-${i}`);
  decryptText(dek, ct, "name", `w-${i}`);
  await wc.encDec("Mario Rossi", "name", `w-${i}`);
  if (noble) noble.encDec("Mario Rossi", "name", `w-${i}`);
  const jct = encryptTextWithExpandedJS(rkPref, rkSuff, "Mario Rossi", 3, "name", `w-${i}`);
  decryptTextWithExpandedJS(rkPref, rkSuff, jct, "name", `w-${i}`);
}

console.log("Running batch encrypt+decrypt benchmarks (30 runs each)...");
const batchResults = {};
for (const N of BATCH_SIZES) {
  const names = makeNames(N);
  const wasmP0 = [], wasmP3 = [], webCrypto = [], nobleJs = [], pureJs = [];

  for (let r = 0; r < REPS; r++) {
    // 1. WASM prefLen=0 (bucketed/local-index mode, single AEAD)
    let t0 = performance.now();
    for (let i = 0; i < N; i++) {
      const ct = encryptText(dek, names[i], 0, "name", String(i));
      const pt = decryptText(dek, ct, "name", String(i));
      if (pt !== names[i]) throw new Error("WASM p0 mismatch");
    }
    wasmP0.push(((performance.now() - t0) * 1000) / N);

    // 2. WASM prefLen=3 (deterministic prefix + randomized suffix, dual AEAD)
    t0 = performance.now();
    for (let i = 0; i < N; i++) {
      const ct = encryptText(dek, names[i], 3, "name", String(i));
      const pt = decryptText(dek, ct, "name", String(i));
      if (pt !== names[i]) throw new Error("WASM p3 mismatch");
    }
    wasmP3.push(((performance.now() - t0) * 1000) / N);

    // 3. Web Crypto API (AES-256-GCM native)
    t0 = performance.now();
    for (let i = 0; i < N; i++) {
      const pt = await wc.encDec(names[i], "name", String(i));
      if (pt !== names[i]) throw new Error("WebCrypto mismatch");
    }
    webCrypto.push(((performance.now() - t0) * 1000) / N);

    // 4. @noble/ciphers (audited pure JS AES-256-GCM-SIV)
    if (noble) {
      t0 = performance.now();
      for (let i = 0; i < N; i++) {
        const pt = noble.encDec(names[i], "name", String(i));
        if (pt !== names[i]) throw new Error("Noble mismatch");
      }
      nobleJs.push(((performance.now() - t0) * 1000) / N);
    }

    // 5. Reference pure JS AES-256-GCM-SIV (prefLen=3) — run up to N=250 to keep fast
    if (N <= 250) {
      t0 = performance.now();
      for (let i = 0; i < N; i++) {
        const ct = encryptTextWithExpandedJS(rkPref, rkSuff, names[i], 3, "name", String(i));
        const pt = decryptTextWithExpandedJS(rkPref, rkSuff, ct, "name", String(i));
        if (pt !== names[i]) throw new Error("PureJS mismatch");
      }
      pureJs.push(((performance.now() - t0) * 1000) / N);
    }
  }

  batchResults[N] = {
    wasm_pref0_us: summarize(wasmP0),
    wasm_pref3_us: summarize(wasmP3),
    webcrypto_gcm_us: summarize(webCrypto),
    noble_gcmsiv_us: noble ? summarize(nobleJs) : null,
    pure_js_gcmsiv_us: pureJs.length ? summarize(pureJs) : null,
  };
  console.log(
    `N=${N}: WASM(p=0)=${batchResults[N].wasm_pref0_us.median.toFixed(1)}µs, ` +
    `WASM(p=3)=${batchResults[N].wasm_pref3_us.median.toFixed(1)}µs, ` +
    `WebCrypto=${batchResults[N].webcrypto_gcm_us.median.toFixed(1)}µs` +
    (noble ? `, @noble=${batchResults[N].noble_gcmsiv_us.median.toFixed(1)}µs` : "") +
    (pureJs.length ? `, PureJS=${batchResults[N].pure_js_gcmsiv_us.median.toFixed(1)}µs` : "")
  );
}

// Payload size scaling (16 B, 256 B, 4096 B)
console.log("Running payload size scaling benchmark...");
const payloadResults = {};
for (const size of [16, 256, 4096]) {
  const sample = "A".repeat(size);
  const wasmP0 = [], wcArr = [], nobleArr = [];
  const M = size === 4096 ? 100 : 200;
  for (let r = 0; r < REPS; r++) {
    let t0 = performance.now();
    for (let i = 0; i < M; i++) {
      const ct = encryptText(dek, sample, 0, "note", String(i));
      decryptText(dek, ct, "note", String(i));
    }
    wasmP0.push(((performance.now() - t0) * 1000) / M);

    t0 = performance.now();
    for (let i = 0; i < M; i++) {
      await wc.encDec(sample, "note", String(i));
    }
    wcArr.push(((performance.now() - t0) * 1000) / M);

    if (noble) {
      t0 = performance.now();
      for (let i = 0; i < M; i++) {
        noble.encDec(sample, "note", String(i));
      }
      nobleArr.push(((performance.now() - t0) * 1000) / M);
    }
  }
  payloadResults[size] = {
    wasm_pref0_us: summarize(wasmP0),
    webcrypto_gcm_us: summarize(wcArr),
    noble_gcmsiv_us: noble ? summarize(nobleArr) : null,
  };
  console.log(
    `Size=${size}B: WASM=${payloadResults[size].wasm_pref0_us.median.toFixed(1)}µs, ` +
    `WebCrypto=${payloadResults[size].webcrypto_gcm_us.median.toFixed(1)}µs` +
    (noble ? `, @noble=${payloadResults[size].noble_gcmsiv_us.median.toFixed(1)}µs` : "")
  );
}

// Realistic bucket-search decryption workload (rows x 2 encrypted columns + client filtering)
console.log("Running bucket-search decryption workloads...");
const bucketWorkloads = {};
for (const rowsCount of [200, 555, 1567]) {
  const rowsWasm = [];
  const rowsWc = [];
  for (let i = 0; i < rowsCount; i++) {
    const fn = firstNames[i % firstNames.length];
    const sn = lastNames[(i * 7) % lastNames.length];
    rowsWasm.push({
      id: `p-${i}`,
      fn: encryptText(dek, fn, 0, "firstname", `p-${i}`),
      sn: encryptText(dek, sn, 0, "surname", `p-${i}`),
    });
    rowsWc.push({
      id: `p-${i}`,
      fn: await wc.encryptOnly(fn, "firstname", `p-${i}`),
      sn: await wc.encryptOnly(sn, "surname", `p-${i}`),
    });
  }
  const wasmMs = [], wcMs = [];
  for (let r = 0; r < REPS; r++) {
    let t0 = performance.now();
    let hits = 0;
    for (const row of rowsWasm) {
      const f = normalizeSearch(decryptText(dek, row.fn, "firstname", row.id));
      const s = normalizeSearch(decryptText(dek, row.sn, "surname", row.id));
      if (f.startsWith("mar") && s.startsWith("ros")) hits++;
    }
    wasmMs.push(performance.now() - t0);

    t0 = performance.now();
    hits = 0;
    for (const row of rowsWc) {
      const f = normalizeSearch(await wc.decryptOnly(row.fn, "firstname", row.id));
      const s = normalizeSearch(await wc.decryptOnly(row.sn, "surname", row.id));
      if (f.startsWith("mar") && s.startsWith("ros")) hits++;
    }
    wcMs.push(performance.now() - t0);
  }
  bucketWorkloads[rowsCount] = {
    wasm_decrypt_filter_ms: summarize(wasmMs),
    webcrypto_decrypt_filter_ms: summarize(wcMs),
  };
  console.log(
    `Bucket ${rowsCount} rows (x2 cols): WASM=${bucketWorkloads[rowsCount].wasm_decrypt_filter_ms.median.toFixed(2)} ms, ` +
    `WebCrypto=${bucketWorkloads[rowsCount].webcrypto_decrypt_filter_ms.median.toFixed(2)} ms`
  );
}

// Mode 3: Client-Cached Local Encrypted Index (20,000 patients x 2 fields: WASM vs Web Crypto)
console.log("Running Mode 3 local encrypted index benchmark (20,000 patients)...");
const N_LOCAL = 20000;
const encRows20k = [];
const wcRows20k = [];
for (let i = 0; i < N_LOCAL; i++) {
  const id = `p-${i}`;
  const fn = firstNames[i % firstNames.length];
  const sn = lastNames[(i * 7) % lastNames.length];
  encRows20k.push({
    id,
    updatedAt: 1700000000 + i,
    fields: {
      firstname: encryptText(dek, fn, 0, "firstname", id),
      surname: encryptText(dek, sn, 0, "surname", id),
    },
  });
  wcRows20k.push({
    id,
    fn: await wc.encryptOnly(fn, "firstname", id),
    sn: await wc.encryptOnly(sn, "surname", id),
  });
}
const rawWireBytes = Buffer.byteLength(JSON.stringify(encRows20k), "utf8");
const api = { decryptText, normalizeSearch, encryptIndexBlob, decryptIndexBlob };
const syncMs = [], wcSyncMs = [], exportMs = [], importMs = [], wcImportMs = [], queryUs = [];
let blobBytes = 0;
for (let r = 0; r < 5; r++) {
  const idx = new LocalEncryptedIndex(api, "patients_20k");
  let t0 = performance.now();
  idx.ingestEncryptedRows(dek, encRows20k);
  syncMs.push(performance.now() - t0);

  t0 = performance.now();
  const blob = idx.exportEncryptedBlob(dek);
  exportMs.push(performance.now() - t0);
  blobBytes = Buffer.byteLength(blob, "utf8");

  const idx2 = new LocalEncryptedIndex(api, "patients_20k");
  t0 = performance.now();
  idx2.importEncryptedBlob(dek, blob);
  importMs.push(performance.now() - t0);

  const wcMap = new Map();
  t0 = performance.now();
  for (const row of wcRows20k) {
    const f = await wc.decryptOnly(row.fn, "firstname", row.id);
    const s = await wc.decryptOnly(row.sn, "surname", row.id);
    wcMap.set(row.id, { f, s });
  }
  wcSyncMs.push(performance.now() - t0);

  const plainJson = JSON.stringify({ lastSync: 1700020000, entries: Array.from(idx.entries.values()) });
  const wcBlob = await wc.encryptBlob(plainJson, "patients_20k");
  t0 = performance.now();
  JSON.parse(await wc.decryptBlob(wcBlob, "patients_20k"));
  wcImportMs.push(performance.now() - t0);

  t0 = performance.now();
  for (let q = 0; q < 200; q++) {
    idx2.search({ firstname: "Mar", surname: "Ros" }, { mode: "prefix", limit: 50 });
  }
  queryUs.push(((performance.now() - t0) * 1000) / 200);
}
const localIndexResults = {
  records: N_LOCAL,
  sync_payload_mb: rawWireBytes / (1024 * 1024),
  encrypted_blob_mb: blobBytes / (1024 * 1024),
  initial_sync_decrypt_ms: summarize(syncMs),
  webcrypto_initial_sync_decrypt_ms: summarize(wcSyncMs),
  export_encrypted_blob_ms: summarize(exportMs),
  import_encrypted_blob_ms: summarize(importMs),
  webcrypto_import_encrypted_blob_ms: summarize(wcImportMs),
  local_query_us: summarize(queryUs),
};
console.log(
  `Local Index (20k patients): wire=${localIndexResults.sync_payload_mb.toFixed(2)} MB, ` +
  `WASM sync=${localIndexResults.initial_sync_decrypt_ms.median.toFixed(0)} ms (WC=${localIndexResults.webcrypto_initial_sync_decrypt_ms.median.toFixed(0)} ms), ` +
  `WASM blob=${localIndexResults.import_encrypted_blob_ms.median.toFixed(0)} ms (WC=${localIndexResults.webcrypto_import_encrypted_blob_ms.median.toFixed(0)} ms), ` +
  `query=${localIndexResults.local_query_us.median.toFixed(0)} µs`
);

// Argon2id (64 MiB, t=10, p=4) + X25519 revocation re-wrap for 100 users
console.log("Running Argon2id (64 MiB, t=10, p=4) and X25519 revocation benchmarks...");
const master = generateSecret();
const pepper = deriveUserPepper(master, "clinician-1");
const kdfCreateMs = [], kdfOpenMs = [];
let samplePk = null;
for (let r = 0; r < 5; r++) {
  let t0 = performance.now();
  const { publicKey, privateSlot } = JSON.parse(createUserIdentity("correct horse battery", pepper, "clinician-1"));
  kdfCreateMs.push(performance.now() - t0);
  samplePk = publicKey;
  const wrap = wrapDekForUser(dek, publicKey, "clinician-1");
  t0 = performance.now();
  const out = openUserSlot("correct horse battery", pepper, "clinician-1", privateSlot, wrap);
  kdfOpenMs.push(performance.now() - t0);
  if (out !== dek) throw new Error("KDF roundtrip failed");
}

// Revocation: re-wrap new DEK for 100 remaining clinicians (WASM X25519 vs Web Crypto ECDH P-256)
const rewrap100Ms = [];
const newDek = generateDek();
for (let r = 0; r < 10; r++) {
  const t0 = performance.now();
  for (let u = 0; u < 100; u++) {
    wrapDekForUser(newDek, samplePk, `clinician-${u}`);
  }
  rewrap100Ms.push(performance.now() - t0);
}

const wcRecipient = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const newDekBytes = fastHexDec(newDek);
const wcRewrap100Ms = [];
for (let r = 0; r < 5; r++) {
  const t0 = performance.now();
  for (let u = 0; u < 100; u++) {
    const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const ss = await crypto.subtle.deriveBits({ name: "ECDH", public: wcRecipient.publicKey }, eph.privateKey, 256);
    const wk = await crypto.subtle.importKey("raw", ss, { name: "AES-GCM" }, false, ["encrypt"]);
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: crypto.getRandomValues(new Uint8Array(12)) }, wk, newDekBytes);
  }
  wcRewrap100Ms.push(performance.now() - t0);
}

const kdfResults = {
  argon2id_create_identity_ms: summarize(kdfCreateMs),
  argon2id_open_slot_ms: summarize(kdfOpenMs),
  x25519_rewrap_100_users_ms: summarize(rewrap100Ms),
  webcrypto_ecdh_p256_rewrap_100_users_ms: summarize(wcRewrap100Ms),
};
console.log(
  `Argon2id (WASM): create=${kdfResults.argon2id_create_identity_ms.median.toFixed(0)} ms, ` +
  `open=${kdfResults.argon2id_open_slot_ms.median.toFixed(0)} ms; ` +
  `Re-wrap 100 users: WASM X25519=${kdfResults.x25519_rewrap_100_users_ms.median.toFixed(1)} ms, ` +
  `WebCrypto P-256=${kdfResults.webcrypto_ecdh_p256_rewrap_100_users_ms.median.toFixed(1)} ms`
);

// Measure storage overhead for typical 15-byte clinical identifier
const sampleP0 = encryptText(dek, "Alessandro", 0, "firstname", "p-1001");
const sampleP3 = encryptText(dek, "Alessandro", 3, "firstname", "p-1001");
const sampleTag6 = searchTag(dek, "Alessandro", 3, "firstname", 6);

const report = {
  environment: {
    cpu: os.cpus()[0]?.model ?? "unknown",
    cores: os.cpus().length,
    platform: `${os.platform()} ${os.release()} (${os.arch()})`,
    node: process.version,
    v8: process.versions.v8,
    wasm_size_bytes: wasmBytes.length,
    noble_ciphers_available: Boolean(noble),
    timestamp: new Date().toISOString(),
  },
  wire_overhead: {
    sample_plaintext: "Alessandro",
    pref0_ciphertext_chars: sampleP0.length,
    pref3_ciphertext_chars: sampleP3.length,
    tag_6bit_chars: sampleTag6.length,
  },
  batch_encdec: batchResults,
  payload_scaling: payloadResults,
  bucket_workloads: bucketWorkloads,
  local_index_20k: localIndexResults,
  kdf_and_revocation: kdfResults,
};

fs.writeFileSync(new URL("./bench_results.json", import.meta.url), JSON.stringify(report, null, 2));
console.log("Wrote experiments/bench_results.json");
