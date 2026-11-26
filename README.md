# client-encdec v3.0

Browser-side searchable field-level encryption in WebAssembly (Rust) for web applications and existing healthcare SQL / Semantic MediaWiki databases.

## What's New in v3.0

* **HKDF-SHA256 Key Separation (RFC 5869):** Distinct 256-bit subkeys (`K_prefix`, `K_suffix`, `K_tag`, `K_index`) are derived from the random `DEK` with explicit domain separation—eliminating raw key reuse across deterministic and randomized modes.
* **Canonical AAD with Record Binding:** Every ciphertext authenticates a length-prefixed AAD tuple `(version, field, recordId, prefix_ct)`, defeating cut-and-paste / cross-patient row-swapping attacks.
* **RustCrypto `argon2` + `zeroize` & Fixsliced AES:** Replaced `rust-argon2` with RustCrypto `argon2` (`features = ["zeroize"]`) and `Zeroizing` key containers; `aes-gcm-siv` compiles to table-free fixsliced AES on `wasm32` (cache-timing resistant).
* **Asymmetric Per-User Envelope Slots (`X25519` + `uslot2` / `wrap2`):** Each user's X25519 private key is protected under Argon2id + a **per-user server pepper** (`HMAC-SHA256(master_secret, userId)`), while the `DEK` is wrapped under each user's public key. Revoking a user rotates the `DEK` and re-wraps it for remaining users **without knowing their passwords**.
* **Clinical Key Escrow:** Built-in offline X25519 recovery keypair + $t$-of-$n$ Shamir's Secret Sharing over $\mathrm{GF}(2^8)$.
* **Web Worker Key Isolation & Mode 3 Local Encrypted Index:** Reference Web Worker ([js/encdec-worker.js](js/encdec-worker.js)) keeps the `DEK` out of `sessionStorage` and off the UI thread; [js/local-index.js](js/local-index.js) provides a zero-query-leakage client-cached search index over legacy SQL databases.
* **Backward Compatibility:** `v2.0` (`|`) and `v2.1` (`.`) ciphertexts and `slot1` slots remain readable for migration via `reencryptText`.

## Search Modes

| Mode | Stored Ciphertext | Server Search | Query Leakage | Best For |
| --- | --- | --- | --- | --- |
| **1. Deterministic Prefix (legacy)** | `v3.<prefix_ct>.<nonce>.<suffix_ct>` (`prefLen > 0`) | `LIKE 'token%'` | Prefix frequency + pattern | Zero-schema-change legacy forms / SMW |
| **2. Bucketed Search Labels (recommended)** | `v3..<nonce>.<suffix_ct>` (`prefLen = 0`) + `b`-bit hex tag column | `WHERE tag = ?` | Bucket frequency + volume (tunable via `b`) | Large SQL tables with minimal server changes |
| **3. Client-Cached Local Index** | `v3..<nonce>.<suffix_ct>` (`prefLen = 0`) | Incremental sync + local IndexedDB (`idx3.`) | **Zero query leakage** (only opaque record fetches) | Hospital registries up to ~20k–100k patients |

## Threat Model Summary

| Adversary | Protected? |
| --- | --- |
| **(i) Passive network eavesdropper** | Encrypted fields only. **HTTPS (or internal CA) is mandatory** for login, cookies, non-sensitive fields, and code integrity. |
| **(ii-a) Static DB dump / stolen backup** | Yes (within mode-specific setup leakage; per-user pepper prevents offline slot cracking). |
| **(ii-b) Honest-but-curious DB/cloud admin observing queries** | Partial for Modes 1–2 (search/access pattern); **zero query leakage** in Mode 3 (only opaque record IDs accessed). Record-bound AAD detects row-swapping. |
| **(iii) Active attacker modifying JS/WASM (MitM on HTTP or compromised web server)** | **No.** Mitigate with HTTPS + Subresource Integrity (SRI), Code Verify, or signed extension / PWA. |

## Build, Test & Benchmark

```bash
# Run Rust unit & integration tests (27 tests)
cargo test

# Build release WebAssembly package
wasm-pack build --target web --release

# Cross-check JavaScript twin & Node.js onboarding demo
node tests/normalize.mjs
node tests/search_tag.mjs
node init_db.mjs

# Reproducible crypto benchmarks (Node.js: WASM vs @noble/ciphers vs Pure JS, all AES-256-GCM-SIV)
node experiments/bench_crypto.mjs

# Live browser demo & 30-run browser benchmark (serve locally via python3 -m http.server 8000):
#   http://localhost:8000/index.html      (interactive form, Web Worker isolation & key lifecycle)
#   http://localhost:8000/benchmark.html  (30-run browser benchmark + downloadable Fig. 2 SVG/PNG plots)

# Multi-seed leakage-abuse experiments (heavy-tailed clinical registry + auxiliary sex LAA)
python experiments/bucket_leakage.py --n 20000 --seeds 20
```

## License

Licensed under Apache License, Version 2.0 ([LICENSE_APACHE](LICENSE_APACHE)).
