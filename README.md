## Description

The HTTPS protocol has enforced a higher level of robustness to several attacks; however, it is not easy to set up the required certificates on intranets, nor is it effective in the case the server confidentiality is not reliable, as in the case of cloud services, or it could be compromised. A simple method is proposed to encrypt the data on the client side, using WebAssembly. Sensitive fields are never sent to the server as clear text. Searching across fields on the server is made possible by an encoding scheme that ensures a stable prefix correspondence between ciphertext and plaintext. The method was developed to secure healthcare data within semantic medical databases; it enables access to sensitive information via a supplementary password while retaining non-sensitive data in clear text. WebAssembly was chosen to guarantee fast and efficient execution of encryption and decryption in the browser.

If you use this library please cite:

Marco Falda and Angela Grassi: "Simple client-side encryption of personal information with Web Assembly", arXiv preprint arXiv:2312.17689, DOI: https://doi.org/10.48550/arXiv.2312.17689, 2023.


## Available functions

The library exports the following functions:

- `generateDek()`: returns a random 256-bit data key (DEK), to be generated once for the database;
- `generateSecret()`: returns a random secret, to be kept by the web server outside the database;
- `createSlot(password, secret, userId, dek)`: returns the slot of a user, that is the DEK wrapped under a key derived from the password and the secret with Argon2id;
- `openSlot(password, secret, userId, slot)`: returns the DEK, or raises an error if the password or the secret are wrong or the slot has been altered;
- `changePassword(oldPassword, newPassword, secret, userId, slot)` and `rotateSecret(password, oldSecret, newSecret, userId, slot)`: return a new slot, without re-encrypting the data;
- `encryptText(key, text, prefLen, field)`: encrypts `text` with the DEK, whose first `prefLen` characters form the searchable prefix (`0` for a fully randomised ciphertext); `field` is the name of the field, used as associated data;
- `searchToken(key, prefix, prefLen, field)`: returns the beginning of the ciphertext, to be used in prefix queries on the server;
- `decryptText(key, ciphertext, field)`: returns the plaintext, or raises an error if the key is wrong or the data have been altered;
- `reencryptText(oldKey, newKey, ciphertext, prefLen, field)`: re-encrypts a value under a new DEK, used when a user is revoked.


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


## Server-side initialization and bulk encryption in Node.js

The same WebAssembly module (`./pkg/client_encdec_bg.wasm`) can be executed directly in Node.js for one-time setup: generating the server secret (`generateSecret()`), the random 256-bit database key (`generateDek()`), per-user slots (`createSlot(...)`), and performing the initial bulk encryption of plaintext records with a full encryption/decryption/validation cycle per entry.

After building the `pkg/` folder, run the included `init_db.mjs` script from the repository root with:

```bash
node init_db.mjs
```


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
