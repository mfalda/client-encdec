## Description

The HTTPS protocol has enforced a higher level of robustness to several attacks; however, it is not easy to set up the required certificates on intranets, nor is it effective in the case the server confidentiality is not reliable, as in the case of cloud services, or it could be compromised. A simple method is proposed to encrypt the data on the client side, using WebAssembly. Sensitive fields are never sent to the server as clear text. Searching across fields on the server is made possible by an encoding scheme that ensures a stable prefix correspondence between ciphertext and plaintext. The method was developed to secure healthcare data within semantic medical databases; it enables access to sensitive information via a supplementary password while retaining non-sensitive data in clear text. WebAssembly was chosen to guarantee fast and efficient execution of encryption and decryption in the browser.

If you use this library please cite:

Marco Falda and Angela Grassi: "Simple client-side encryption of personal information with Web Assembly", arXiv preprint arXiv:2312.17689, DOI: https://doi.org/10.48550/arXiv.2312.17689, 2023.


## What it protects, and what it does not

| Adversary | Protected? |
| --- | --- |
| (i) Passive eavesdropper on the network | Only the encrypted fields. Use HTTPS for everything else (login, cookies, other fields). |
| (ii) Someone who obtains a copy of the database (dump, backup, curious administrator) | Yes, within the leakage listed below. |
| (iii) Someone who can modify the code served to the browser | **No.** The code receives the password. |

**Leakage of the searchable prefix.** Equal prefixes in the same field produce equal ciphertexts,
so whoever has the database learns how often each prefix occurs. The ciphertext length reveals
the length of the first `prefLen` characters. Use the shortest useful prefix, and encrypt with
`prefLen = 0` the fields that do not need to be searched.

**Length of the rest.** The non-searchable part is padded to a multiple of `padBlock` bytes
(32 by default) and the padding is removed on decryption, so the length is visible only by bucket.

**Not covered:** availability (whoever holds the database can delete it: keep backups) and, unless
you add a version/identifier to the associated data, replay of old values.

## Available functions

The library exports the following functions:

- `generateDek()`: returns a random 256-bit data key (DEK), to be generated once for the database;
- `generateSecret()`: returns a random secret, to be kept by the web server outside the database;
- `createSlot(password, secret, userId, dek)`: returns the slot of a user, that is the DEK wrapped under a key derived from the password and the secret with Argon2id;
- `openSlot(password, secret, userId, slot)`: returns the DEK, or raises an error if the password or the secret are wrong or the slot has been altered;
- `changePassword(oldPassword, newPassword, secret, userId, slot)` and `rotateSecret(password, oldSecret, newSecret, userId, slot)`: return a new slot, without re-encrypting the data;
- `encryptText(key, text, prefLen, field[, padBlock])`: encrypts `text` with the DEK, whose first `prefLen` characters form the searchable prefix (`0` for a fully randomised ciphertext); the rest is padded to a multiple of `padBlock` bytes (default 32, range 1–4096) and the padding is removed by `decryptText`; `field` is the name of the field, used as associated data;
- `searchToken(key, prefix, prefLen, field[, maxChars])`: returns the beginning of the ciphertext, to be used in prefix queries on the server, optionally truncated to `maxChars` characters;
- `normalizeSearch(text)`: normalises a search term (NFKD, case folding, accents, spaces and `_ - ' ’ ʼ` removed, after the accent rule of CirrusSearch); not applied to stored text; JavaScript twin: `normalizeSearchJS`;
- `searchTag(key, term, prefLen, field, bits)`: search label for bucketed search, `bits` (1–32) bits of an HMAC of the normalised prefix, as hex; store it in a separate column and encrypt the value with `prefLen = 0`; the server returns the whole bucket and the client discards the false positives after decrypting; JavaScript twin: `searchTagJS` (asynchronous); see `experiments/`;
- `decryptText(key, ciphertext, field)`: returns the plaintext, or raises an error if the key is wrong or the data have been altered;
- `reencryptText(oldKey, newKey, ciphertext, prefLen, field[, padBlock])`: re-encrypts a value under a new DEK, used when a user is revoked.



## How the keys work

```
password + salt + SECRET --Argon2id--> KEK --unwraps--> DEK (random 256-bit) --encrypts--> data
                                                  ^
                                          slot (one per user, stored in the database)
```

* All data are encrypted with one random 256-bit data key, the **DEK**.
* Each user has a **slot**: the DEK wrapped (AES-256-GCM-SIV) under a key derived from their
  password, a random salt and the **server secret** with Argon2id (64 MiB, 10 iterations, 4 lanes).
* **Changing a password** re-wraps only the user's slot; the data are not re-encrypted.
* A wrong password, a wrong secret or an altered slot make `openSlot` fail: no separate check value.
* **Revoking a user** needs a new DEK: deleting their slot is not enough, because they may have
  kept a copy of the DEK. Re-encrypt the data with `reencryptText` and re-create the other slots.
  Data copied before the rotation remain readable by the revoked user.

## The server secret

The library never reads the secret from anywhere: **it is a parameter** (a hex string of at least
16 bytes) that your application passes to `createSlot`, `openSlot`, `changePassword` and
`rotateSecret`. A WebAssembly module in the browser cannot read the server's files, so deciding
where the secret lives and how it reaches the browser is the job of your application.

What it is for: an attacker who has only a copy of the database cannot test password guesses
offline, because the slot does not open without the secret.

Recommended handling:

* Generate it once with `generateSecret()` (for instance in Node.js) and store it **on the web
  server only**: a file outside the web root readable only by the web server user (mode 0400),
  an environment variable, or a secret manager.
* **Never** put it in the database, in wiki pages, in a static JavaScript file served to everybody,
  or in the source repository.
* Keep a **separate backup** (not together with the database backups): without the secret the data
  cannot be decrypted. `rotateSecret` changes it by re-wrapping the slots.
* Deliver it to the browser from an endpoint that checks the session and the user's permission,
  over HTTPS, with `Cache-Control: no-store`, rate limiting and logging.
* It only helps if the web server and the database are separate, or if the database can be leaked
  without the server's files. An attacker who controls the web server gets the secret.
* Use an encryption password **different from the login password**: the login password passes
  through the server.
## Usage example

```javascript
import init, { openSlot, encryptText, decryptText, searchToken }
  from "./pkg/client_encdec.js";

await init();
// after login over HTTPS:
const { slot, secret } = await (await fetch("/encdec/session")).json();
const key = openSlot(password, secret, userId, slot);

const PREF_LEN = 3;
const ct = encryptText(key, "Mario", PREF_LEN, "firstname");
const pt = decryptText(key, ct, "firstname");
const token = searchToken(key, "Mar", PREF_LEN, "firstname");
```



## Data format

```
v2.<prefix ciphertext, hex>.<nonce, hex>.<suffix ciphertext, hex>
```

Hexadecimal and `.` only: no characters with a special meaning in wikitext, SQL `LIKE` or
Semantic MediaWiki. Slots have the form
`slot1|m=<KiB>,t=<iterations>,p=<lanes>|<salt>|<nonce>|<wrapped DEK>` and are meant to be stored in
a database column, not in wiki text.

## Semantic MediaWiki

* For properties of type Text, the SMW documentation says that wildcard (`~`) searches look only at
  the first 40 characters of values longer than 72 characters (300 with
  `$smwgFieldTypeFeatures = SMW_FIELDT_CHAR_LONG`; no limit with ElasticStore). Pass
  `maxChars = 40` to `searchToken`, or check the limit on your installation.
* The slot and the secret should be handled by a small extension: the secret on the server side,
  delivered through an API endpoint reserved to logged-in users of an authorised group.
## Server-side initialization and bulk encryption in Node.js

The same WebAssembly module (`./pkg/client_encdec_bg.wasm`) can be executed directly in Node.js for one-time setup: generating the server secret (`generateSecret()`), the random 256-bit database key (`generateDek()`), per-user slots (`createSlot(...)`), and performing the initial bulk encryption of plaintext records with a full encryption/decryption/validation cycle per entry.

After building the `pkg/` folder, run the included `init_db.mjs` script from the repository root with:

```bash
node init_db.mjs
```


## Migrating

* **From v1:** the key, the ciphertext format and the API are not supported. Decrypt every value with
  the old library, generate a DEK and a secret, create a slot for each user, and re-encrypt the values
  with `encryptText`.
* **From v2.0.0:** values written by v2.0.0 (separator `|`, no padding) can still be decrypted.
  Prefix search does not match them: re-encrypt them with `reencryptText(key, key, ct, prefLen, field)`
  to move them to the current format.

## Compiling

Compile the source code with the command (in the script `build_pkg.sh`):

```bash
wasm-pack build --target web
```

The package will be created in the `pkg/` folder.


## Tests

Run the unit and integration tests with:

```bash
cargo test
```

## Benchmarking

In the file `index.html` there is an example form and a benchmark. Because browsers block ES module and WebAssembly `fetch()` requests over the `file://` protocol (CORS restriction), `index.html` must be served by a local HTTP server:

- **Linux / macOS** (`example_server.sh`):
  ```bash
  python3 -m http.server 8000
  ```
- **Windows** (`example_server.bat`):
  ```bat
  python -m http.server 8000
  ```

Then open `http://localhost:8000/index.html` in your browser.

## License

Licensed under Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
