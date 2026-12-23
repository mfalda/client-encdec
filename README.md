# client-encdec v3.0

Browser-side searchable field-level encryption in WebAssembly (Rust) for web applications and existing healthcare SQL / Semantic MediaWiki databases.

## What's New in v3.0

- **HKDF-SHA256 Key Separation (RFC 5869):** Distinct 256-bit subkeys (`K_prefix`, `K_suffix`, `K_tag`, `K_index`) are derived from the random `DEK` with explicit domain separation—eliminating raw key reuse across deterministic and randomized modes.
- **Canonical AAD with Record Binding:** Every ciphertext authenticates a length-prefixed AAD tuple `(version, field, recordId, prefix_ct)`, defeating cut-and-paste / cross-patient row-swapping attacks.
- **RustCrypto `argon2` + `zeroize` & Fixsliced AES:** Replaced `rust-argon2` with RustCrypto `argon2` (`features = ["zeroize"]`) and `Zeroizing` key containers; `aes-gcm-siv` compiles to table-free fixsliced AES on `wasm32` (cache-timing resistant).
- **Asymmetric Per-User Envelope Slots (`X25519` + `uslot2` / `wrap2`):** Each user's X25519 private key is protected under Argon2id + a **per-user server pepper** (`HMAC-SHA256(master_secret, userId)`), while the `DEK` is wrapped under each user's public key. Revoking a user rotates the `DEK` and re-wraps it for remaining users **without knowing their passwords**.
- **Clinical Key Escrow:** Offline X25519 recovery keypair + $t$-of-$n$ Shamir's Secret Sharing over $\mathrm{GF}(2^8)$ (`vsss-rs`).
- **Web Worker Key Isolation & Mode 3 Local Encrypted Index:** Reference Web Worker ([js/encdec-worker.js](js/encdec-worker.js)) keeps the `DEK` out of `sessionStorage` and off the UI thread; it also holds the zero-query-leakage client-cached search index of [js/local-index.js](js/local-index.js), so the page receives search results and never the `DEK`.
- **Backward Compatibility:** `v2.0` (`|`) and `v2.1` (`.`) ciphertexts and `slot1` slots remain readable for migration via `reencryptText`.

## Search Modes

| Mode | Stored Ciphertext | Server Search | Query Leakage | Best For |
|----|----|----|----|----|
| **1. Deterministic Prefix (legacy)** | `v3.<prefix_ct>.<nonce>.<suffix_ct>` (`prefLen > 0`) | `LIKE 'token%'` | Prefix frequency + pattern | Zero-schema-change legacy forms / SMW |
| **2. Bucketed Search Labels** | `v3..<nonce>.<suffix_ct>` (`prefLen = 0`) + `b`-bit hex tag column | `WHERE tag = ?` | Bucket frequency + volume (tunable via `b`) | Large SQL tables with minimal server changes |
| **3. Client-Cached Local Index (recommended)** | `v3..<nonce>.<suffix_ct>` (`prefLen = 0`) | Incremental sync + local IndexedDB (`idx3.`) | **Zero query leakage** (only opaque record fetches) | Hospital registries up to \~20k patients |

## Threat Model Summary

| Adversary | Protected? |
|----|----|
| **(i) Passive network eavesdropper** | Encrypted fields only. **HTTPS (or internal CA) is mandatory** for login, cookies, non-sensitive fields, and code integrity. |
| **(ii-a) Static DB dump / stolen backup** | Yes (within mode-specific setup leakage; per-user pepper prevents offline slot cracking). |
| **(ii-b) Honest-but-curious DB/cloud admin observing queries** | Partial for Modes 1–2 (search/access pattern); **zero query leakage** in Mode 3 (only opaque record IDs accessed). Record-bound AAD detects row-swapping. |
| **(iii) Active attacker modifying JS/WASM (MitM on HTTP or compromised web server)** | **No.** Mitigate with HTTPS + Subresource Integrity (SRI), Code Verify, or signed extension / PWA. |

## How the keys work

```         
master_secret (server only) --HMAC-SHA256(userId)--> pepper_u (delivered to the browser after login)

passphrase_u + salt (in uslot2) + pepper_u --Argon2id--> KEK_u --unwraps--> sk_u (X25519 private key, in uslot2)
wrap2 (DEK wrapped for pk_u) + sk_u --X25519 + HKDF--> DEK (random 256-bit, Web Worker memory only)
DEK --HKDF-SHA256--> K_prefix, K_suffix, K_tag, K_index  --> ciphertexts, search labels, local index
```

- **One DEK** encrypts the whole database. It is generated once and never stored in clear.
- Each user has a **`uslot2`** (their X25519 private key, protected by passphrase + salt + per-user pepper) and a **`wrap2`** (a copy of the DEK sealed to their public key). Both are plain data kept in your database, not functions.
- The administrator can give access to a user, or take it away, knowing only that user's **public key**: nobody else's passphrase is needed.
- The **master secret** and the **escrow shares** are the only secrets that live outside the database.

## Available functions

All functions are exported by `pkg/client_encdec.js` (browser, Web Worker or Node.js). Keys and secrets are hex strings.

| Group | Function | What it does |
|----|----|----|
| Setup | `generateDek()` | Random 256-bit database key. Call it once. |
|  | `generateSecret()` | Random server master secret (store it on the server only). |
|  | `deriveUserPepper(masterSecret, userId)` | Per-user pepper, `HMAC-SHA256(master_secret, userId)`; computed on the server, never stored. |
| Users | `createUserIdentity(password, userPepper, userId)` | Returns JSON `{publicKey, privateSlot}`; `privateSlot` is the `uslot2` string. |
|  | `wrapDekForUser(dek, publicKey, userId)` | Returns the `wrap2` string for that user (the administrator needs no passphrase). |
|  | `openUserSlot(password, userPepper, userId, privateSlot, wrappedDek)` | Login: returns the DEK; fails on a wrong passphrase, pepper, user id or altered data. |
|  | `changeUserPassword(oldPassword, newPassword, userPepper, userId, privateSlot)` | New `privateSlot`; the data and `wrap2` stay as they are. |
|  | `rotateUserPepper(password, oldPepper, newPepper, userId, privateSlot)` | New `privateSlot` under a new pepper (needed if the master secret changes). |
| Escrow | `generateEscrowKeypair()` | JSON `{publicKey, secretKey}`: wrap the DEK for `publicKey`, split `secretKey`. |
|  | `splitSecret(secretHex, t, n)` / `combineShares(shares)` | Shamir t-of-n shares (`sss1\|...`) and their recombination. |
|  | `openEscrowWrap(escrowSecretKey, escrowId, wrappedDek)` | Returns the DEK from the escrow wrap. |
| Data | `encryptText(key, text, prefLen, field, recordId[, padBlock])` | `v3.<prefix_ct>.<nonce>.<suffix_ct>`; `prefLen = 0` for Modes 2 and 3. `recordId` is required (an empty one is rejected): it binds the ciphertext to its row. |
|  | `decryptText(key, ct, field, recordId)` | Plaintext, or an error if the key, field or record are wrong or the data were altered. |
|  | `reencryptText(oldKey, newKey, ct, prefLen, field, recordId[, padBlock])` | Moves a value (v2 or v3) to another DEK. It does not recompute search labels: use `searchTag` on the plaintext. |
| Search | `normalizeSearch(text)` | NFKD, case folding, no accents or spaces. |
|  | `searchTag(key, term, prefLen, field, bits)` | Mode 2 label: `bits` bits (1-32) of an HMAC of the normalised prefix, as hex. |
|  | `searchToken(key, prefix, prefLen, field[, maxChars])` | Mode 1: the beginning of the ciphertext, for `LIKE 'token%'`. |
|  | `encryptIndexBlob(key, plaintext, indexName)` / `decryptIndexBlob(key, blob, indexName)` | Mode 3: the local index cached in IndexedDB. |
| Legacy v2 | `createSlot`, `openSlot`, `changePassword`, `rotateSecret` | Single-secret slots of v2, kept for migration. |

### The Web Worker

In the browser, call these functions through [`js/encdec-worker.js`](js/encdec-worker.js) rather than from the page: the worker opens the slot and keeps the DEK, and the page sends messages `{ id, op, payload }` and receives `{ id, ok, result }` or `{ id, ok: false, error }`. No message returns the DEK.

| Group | `op` | `payload` → `result` |
|----|----|----|
| Key | `unlockUserSlot` | `{ password, userPepper, userId, privateSlot, wrappedDek }` → `{ unlocked: true }` |
|  | `lock` | → `{ unlocked: false }`; forgets the DEK and every Mode 3 index |
| Fields | `encryptField`, `decryptField`, `decryptBatch` | as `encryptText` / `decryptText` |
| Search | `searchToken`, `searchTag`, `normalizeSearch` | Modes 1 and 2 |
| Mode 3 | `indexIngest` | `{ indexName, rows: [{ id, updatedAt, deleted?, fields: { field: "v3.…" } }] }` → `{ indexName, count, lastSync }`; decrypts the rows from the sync endpoint into the index |
|  | `indexSearch` | `{ indexName, queries: { field: "text" }, mode: "prefix" \| "substring", limit }` → `[{ id, ...fields }]` |
|  | `indexSave` / `indexLoad` | `{ indexName, dbName?, key? }`: the index, encrypted under `K_index`, to and from IndexedDB, from inside the worker |
|  | `indexExport` / `indexImport` | the same encrypted blob, through the page |
|  | `indexInfo`, `indexDrop` | size and last sync; drop one index (or all) |

Mode 3 at login: `unlockUserSlot`, then `indexLoad`, then `indexIngest` with the records modified since `lastSync`, then `indexSave`. A new unlock or a `lock` drops the indexes in memory.

## Administration

The service operations are small Node.js scripts in [`admin/`](admin/), meant to be run **on the application server** from the repository root, after building `pkg/` (`wasm-pack build --target web --release`). They do not touch the database: they read and write JSON / JSON Lines files that your application imports and exports. Node.js 22 was used for the tests; the scripts only use standard modules (`fs`, `readline`, `crypto`), so Node.js 20 or later should work.

| File | Contents | Where | Secret? |
|----|----|----|----|
| `master.secret` | Server master secret | Application server only, mode 0400, **never on the database server, backed up apart from the database** | Yes |
| `users.json` | Per user: `publicKey`, `privateSlot` (`uslot2`), `wrappedDek` (`wrap2`) | Your database (one row per user) | No by itself, but a stolen copy plus the master secret allows offline passphrase guessing |
| `escrow.json` | Escrow public key and `wrap2` of the DEK | Your database | No |
| `escrow-shares/share-N.txt` | Shamir shares of the escrow private key | One per custodian, **not on the server** | Yes |
| the DEK |  | Nowhere: it exists in memory only | Yes |

Passphrases are read from the terminal without echo. Without a terminal (cron, tests) the scripts use `ENCDEC_ADMIN_PASSPHRASE` and `ENCDEC_NEW_PASSPHRASE`, which are less safe because environments can be read by other processes. No passphrase is ever taken from the command line.

### Two servers: application and database

The setup involves two machines (or two roles, if they run on the same host):

|   | Application server (web server, e.g. MediaWiki) | Database server (MariaDB/MySQL) |
|----|----|----|
| Holds | `master.secret`; the `admin/` scripts and `pkg/`; the code that serves the session values (below) | Tables `encdec_users` and `encdec_escrow`; the encrypted columns and, for Mode 2, the label columns |
| Must not hold | The DEK on disk, the escrow shares | `master.secret`, the pepper, the DEK |
| You install | The scripts of this section and a **session endpoint** you write for your application | Only the tables (`CREATE TABLE`, `ALTER TABLE` below) and the data (`import.sql`) |

The browser never talks to the database. After login it asks the application server for its key material; the application server reads that user's row from `encdec_users` on the database server, computes the pepper from `master.secret`, and answers with `userId`, `userPepper`, `uslot2` (`privateSlot`) and `wrap2` (`wrappedDek`). This endpoint is **not** part of the library: for MediaWiki see the sketch in *MediaWiki and Semantic MediaWiki*. The demo (`index.html` served by `python3 -m http.server`) does not include it: it simulates the server inside the page.

Keeping `master.secret` off the database server is what makes a stolen database dump useless for offline passphrase guessing.

### Where the data goes (database)

Nothing here needs a special database: three kinds of data, each in an ordinary table.

| What | Where in the database | Does it reach the browser? |
|----|----|----|
| `users.json`: per user `publicKey`, `uslot2`, `wrap2` | New table `encdec_users`, one row per user | Only the logged-in user's **own** `uslot2` and `wrap2`, after authentication, together with the pepper. Never other users' rows |
| `escrow.json`: public key and `wrap2` of the escrow | New table `encdec_escrow`, one row | No. Only the administration scripts and the recovery use it |
| Encrypted values (`v3.…`) | The **same columns** as before, only longer | Yes, as before: the application sends them and the browser decrypts them |
| Search labels | **Mode 2 only:** one extra column `<field>_tag` per searchable field | No. The browser computes the label with `searchTag` and sends it as a query parameter; the column is only compared in `WHERE` |

Mode 1 needs no extra column (`LIKE 'token%'` runs on the column itself). Mode 3 needs no label column either; for the incremental synchronisation your application must be able to list the records modified and deleted since the last sync, so the table needs a "modified at" column if it has none (this is a requirement of the reference design as described in the paper, not something the scripts check). The master secret and the pepper are never in the database.

**Sizes.** A value of up to 31 bytes is 125 characters long (183 in Mode 1 with `prefLen` 3), plus 64 characters for each further 32 bytes, so use `VARCHAR(512)` or `TEXT` for the encrypted columns. A label of `b` bits takes `ceil(b/4)` hexadecimal characters (`CHAR(2)` for `b` = 6, `CHAR(3)` for 12). In MariaDB/MySQL (InnoDB):

``` sql
CREATE TABLE encdec_users (
  user_id    VARCHAR(64)  NOT NULL,         -- the same id used to derive the pepper (e.g. the numeric MediaWiki user id)
  public_key CHAR(64)     NOT NULL,
  uslot2     VARCHAR(512) NOT NULL,
  wrap2      VARCHAR(512) NOT NULL,
  PRIMARY KEY (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

CREATE TABLE encdec_escrow (
  id         VARCHAR(64)  NOT NULL,
  public_key CHAR(64)     NOT NULL,
  wrap2      VARCHAR(512) NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

-- the columns of your own table: wider, plus the labels (Mode 2) with an index
ALTER TABLE patients
  MODIFY firstname VARCHAR(512) NOT NULL,
  MODIFY surname   VARCHAR(512) NOT NULL,
  ADD COLUMN firstname_tag CHAR(2) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN surname_tag   CHAR(2) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD INDEX idx_names_tag (surname_tag, firstname_tag);

-- Mode 2 query: the browser sends the two labels it computed
SELECT id, firstname, surname FROM patients WHERE surname_tag = ? AND firstname_tag = ?;
```

The `INSERT` and `UPDATE` statements are generated by a script, so nobody copies long strings by hand:

``` bash
node admin/export-sql.mjs --users encdec-state/users.json --escrow encdec-state/escrow.json \
     --records encrypted.jsonl --table patients > import.sql
mariadb mydb < import.sql          # or: mysql mydb < import.sql
```

It only prints statements, in one transaction (`START TRANSACTION; … COMMIT;`): users and escrow as `INSERT … ON DUPLICATE KEY UPDATE` (the same command adds a new user and replaces the `wrap2` of an existing one), each line of the records file as `UPDATE <table> SET <column> = <value>, … WHERE id = <id>` (the key column can be changed with `--key`). Values that contain anything but plain letters, digits and `._|=,:@/+-` are written as `CONVERT(X'…' USING utf8mb4)`, which does not depend on the server's quoting mode. Table and column names are checked (letters, digits, `_`). With several record tables use `--no-transaction` and add `START TRANSACTION;` / `COMMIT;` yourself, so that a reset stays a single transaction.

### 1. First setup

``` bash
node admin/init.mjs --admin alice --threshold 2 --shares 3      # asks alice's passphrase twice
```

It creates `encdec-state/` with the master secret, the administrator's `uslot2` and `wrap2`, the escrow (`escrow.json`) and the 3 share files. Then:

1.  Give each share file to a **different** custodian (for example DPO, CISO, medical director) and delete the files from the server.
2.  Back up `master.secret` apart from the database backups: without it no slot opens.
3.  Import `users.json` and `escrow.json` into your database (tables and command in *Where the data goes*; `node admin/export-sql.mjs --users … --escrow …` prints the statements). Never import `master.secret`.
4.  Encrypt the existing data. Export the plaintext columns as JSON Lines (`{"id":"p-001","firstname":"Mary","surname":"Willis","sex":"F"}` per line), describe them in a copy of [`admin/fields.example.json`](admin/fields.example.json), and run:

``` bash
node admin/encrypt-records.mjs --admin alice --records plain.jsonl --fields fields.json --out encrypted.jsonl
```

Columns listed in `fields.json` are encrypted (`prefLen` 0 for Modes 2 and 3, \> 0 for Mode 1) and get a `<field>_tag` label if `tag` is set; the others (for example the clinical columns kept for statistics) are copied unchanged. The record id is bound into each ciphertext: your application must use the same string as `recordId` when it decrypts.

### 2. Adding a user

``` bash
node admin/add-user.mjs --admin alice --user bob
```

The administrator needs only their own passphrase. The script prints a one-time passphrase for the new user; give it through another channel, and have the user change it at the first login with `changeUserPassword` (the reference Web Worker `js/encdec-worker.js` does not expose that call yet: add a message type for it in your application). Import the new entry of `users.json` into your database (`node admin/export-sql.mjs --users encdec-state/users.json` prints an `INSERT … ON DUPLICATE KEY UPDATE` for every user: re-running it for existing users is harmless).

### 3. The per-user pepper

After authenticating a user, the **application server** computes `deriveUserPepper(master_secret, userId)`, reads that user's `uslot2` and `wrap2` from `encdec_users` on the **database server**, and sends the three values to the browser (the session endpoint of *Two servers*). **The master secret never goes to the browser.** The pepper is derived, not stored: do not put it in the database. `node admin/pepper.mjs <userId>` prints it, for tests and for checking an implementation in another language.

Use a `userId` that never changes (for example a numeric id): if it changes, the pepper changes and the user's slot no longer opens.

### 4. Routine operations

- **Passphrase change:** in the browser, with `changeUserPassword`; store the returned `privateSlot`. Data and `wrap2` stay as they are.
- **Removing a user, or suspecting a leak:** deleting their `wrap2` is *not* enough, because they may have kept the DEK. Use the full reset below.
- **Master secret change:** every user's slot has to be re-wrapped with `rotateUserPepper` (it needs the user's passphrase, so it happens in the browser at login, with old and new pepper). There is no admin script for it; it is covered by a Rust test only.

### 5. Full reset after a violation of the DEK

Use it when the DEK may have been exposed (a user's browser was compromised while unlocked, the DEK appeared in a log or a dump, `t` or more escrow shares leaked) or when a user must lose access for good. It generates a **new DEK**, re-encrypts every value, recomputes every search label, wraps the new DEK for the users that remain and for the escrow key.

1.  **Contain.** Take the application read-only, lock out the suspected users, and keep a copy of the database and of `encdec-state/`.
2.  **Export** every encrypted column of every table as JSON Lines (the record id, the ciphertexts and the `<field>_tag` columns), and list **all** encrypted fields in `fields.json`: a field left out stays under the old DEK and nobody can read it afterwards.
3.  **Rotate:**

``` bash
node admin/rotate-dek.mjs --admin alice --records records.jsonl --fields fields.json \
     --revoke carol --new-escrow 2,3 --out rotated/
```

- `--revoke` removes users (comma separated); the others keep their passphrase and need no action.
- `--new-escrow t,n` also creates a new escrow key and new shares (in `rotated/escrow-shares/`); use it whenever custodians or share files may be compromised: the old shares become useless.
- If no administrator can unlock, add `--shares share-1.txt,share-3.txt` to recover the old DEK from the escrow.
- Nothing is written if a single value fails to decrypt (tampered row, wrong record id, already rotated). The script also checks that the old DEK no longer opens the new values and that they are bound to their record. `rotated/REPORT.json` records the counts, the date and the library and Node versions.

4.  **Import** `rotated/records.jsonl`, `users.json` and `escrow.json` into the database in **one transaction** (`node admin/export-sql.mjs --records rotated/records.jsonl --table patients --users rotated/users.json --escrow rotated/escrow.json > rotated/import.sql`, then run it), then copy the new `users.json` and `escrow.json` over the ones in `encdec-state/`. Check a login with an administrator and a user who was kept.
5.  **Invalidate the clients.** Browsers hold the old DEK in memory and Mode 3 local indexes are encrypted under it: force a new login and drop the IndexedDB index (the old blob cannot be opened with the new DEK; it is rebuilt at the next login).
6.  **Treat the old data as exposed.** The rotation protects what is written afterwards. Whatever the attacker copied before it, and every backup made before it, still opens with the old DEK: destroy or re-encrypt old backups, and do not assume the data in them is confidential.
7.  If the master secret or the passphrases were also exposed, change the master secret (see above) and have the users choose new passphrases. If an attacker still controls the application server, a new DEK does not help: it would serve altered code (threat model, case iii).

### 6. Recovery from the escrow

When nobody can unlock (all passphrases lost), `t` custodians bring their shares:

``` bash
node admin/recover.mjs --shares share-1.txt,share-3.txt --user alice
```

The DEK is recovered in memory and the user gets a new identity, a new `wrap2` and a one-time passphrase. The DEK itself does not change: if it may have been exposed, run the full reset next.

### Checks

`node tests/admin_flow.mjs` runs the whole sequence on a temporary folder (initialisation, two users, first encryption, rotation with a revoked user and a new escrow, recovery from shares, plus negative controls: wrong passphrase, swapped rows, already encrypted values, one share, old shares). It takes about 30 s on Node 22.

## Data formats

```         
v3.<prefix ciphertext, hex>.<nonce, hex>.<suffix ciphertext, hex>        (prefix empty for Modes 2 and 3)
uslot2|m=<KiB>,t=<iterations>,p=<lanes>|<salt>|<nonce>|<public key>|<wrapped private key>
wrap2|<ephemeral public key>|<nonce>|<wrapped DEK>
sss1|<x>|<t>|<share, hex>
```

Hexadecimal and `.` only in ciphertexts: no characters with a special meaning in wikitext, SQL `LIKE` or Semantic MediaWiki. Slots and wraps are meant for a database column, not for wiki text.

## MediaWiki and Semantic MediaWiki

- **What reaches the browser.** After login the server sends `userId`, `userPepper`, `privateSlot` (`uslot2`) and `wrappedDek` (`wrap2`) of *that* user. It never sends the master secret.
- **mw.config.** Variables that depend on the user or request are exported to JavaScript with the [`MakeGlobalVariablesScript`](https://www.mediawiki.org/wiki/Manual:Hooks/MakeGlobalVariablesScript) hook and read in the browser with `mw.config.get`. Do **not** use `ResourceLoaderGetConfigVars` for this: it is for static, site-wide values and is delivered through the shared startup module ([hook documentation](https://doc.wikimedia.org/mediawiki-core/master/php/interfaceMediaWiki_1_1ResourceLoader_1_1Hook_1_1ResourceLoaderGetConfigVarsHook.html)).
- **Caching.** A page that carries these values must not be stored by shared caches (CDN, file cache): check this in your installation. Values in the page are readable by any script of the page, so CSP and SRI matter (threat model, case iii). A dedicated API endpoint for authorised users, answering with `Cache-Control: no-store`, is a stricter alternative.
- **Stable user id.** Use a numeric id (`$user->getId()`), not the user name: a renamed user would get another pepper and lose access to the slot.

PHP sketch (not run: adapt it to your MediaWiki version):

``` php
// extension.json: "Hooks": { "MakeGlobalVariablesScript": "MyEncdec\\Hooks::onMakeGlobalVariablesScript" }
public static function onMakeGlobalVariablesScript( array &$vars, OutputPage $out ) {
    $user = $out->getUser();
    if ( !$user->isRegistered() /* && member of the authorised group */ ) {
        return;
    }
    $uid = (string)$user->getId();
    $master = trim( file_get_contents( '/etc/mediawiki/encdec.master' ) ); // outside the web root, mode 0400
    $info = 'client-encdec v3 user-pepper';
    $msg = pack( 'N', strlen( $info ) ) . $info . pack( 'N', strlen( $uid ) ) . $uid;
    $vars['clientEncdec'] = [
        'userId' => $uid,
        'userPepper' => hash_hmac( 'sha256', $msg, hex2bin( $master ) ),
        'privateSlot' => /* uslot2: SELECT uslot2, wrap2 FROM encdec_users WHERE user_id = ? (database server) */,
        'wrappedDek' => /* wrap2 from the same row */,
    ];
}
```

``` javascript
const cfg = mw.config.get( 'clientEncdec' ); // null for users without access
worker.postMessage( { id: 1, op: 'unlockUserSlot', payload: { password, ...cfg } } );
```

**Test vector** for any reimplementation of the pepper (master secret = bytes `00 01 ... 1f`, hex `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`):

| userId | pepper |
| --- | --- |
| `alice` | `e81657a1d35f38a61f521c48c9eb90fa961d0244ff76fa174a767195a0b187dc` |
| `Àlex 1` | `30cf616cf048d12b22e982f69d2334e17bf71a2c057a3302dc6b9bf550248d2e` |

The formula is the HMAC-SHA256 of the length-prefixed pair (`"client-encdec v3 user-pepper"`, `userId`), each element preceded by its length as 4 bytes big-endian, with the master secret bytes as key. A Python implementation was checked against `deriveUserPepper` on these values; the PHP sketch above was not run.

- **Semantic MediaWiki.** For properties of type Text, the SMW documentation says that wildcard (`~`) searches look only at the first 40 characters of values longer than 72 characters (300 with `$smwgFieldTypeFeatures = SMW_FIELDT_CHAR_LONG`; no limit with ElasticStore). Pass `maxChars = 40` to `searchToken`, or check the limit on your installation. Slots and wraps are data for a table, not for wiki pages.

## Migrating from v2

- **From v2.0 or v2.1:** values can still be decrypted, and `reencryptText(key, key, ct, prefLen, field, recordId)` moves them to the v3 format with record binding. v2 `slot1` slots open with `openSlot`; create v3 identities and `wrap2` with `admin/add-user.mjs` after `admin/init.mjs` (or reuse the existing DEK with `wrapDekForUser`).
- **From v1:** the key, the ciphertext format and the API are not supported. Decrypt every value with the old library, create a DEK and the users with `admin/init.mjs`, and encrypt the values with `admin/encrypt-records.mjs`.

## Build, Test & Benchmark

``` bash
# Run Rust unit & integration tests (33 tests)
cargo test

# Build release WebAssembly package
wasm-pack build --target web --release

# Cross-check JavaScript twin & Node.js onboarding demo
node tests/normalize.mjs
node tests/search_tag.mjs
node tests/worker_index.mjs  # Mode 3 index inside the worker; the DEK never reaches the page
node init_db.mjs
node tests/admin_flow.mjs   # administration scripts: setup, rotation, escrow recovery (about 30 s)

# Reproducible crypto benchmarks (Node.js: WASM vs @noble/ciphers vs Pure JS, all AES-256-GCM-SIV)
node experiments/bench_crypto.mjs

# Live browser demo & 30-run browser benchmark (serve locally via python3 -m http.server 8000):
#   http://localhost:8000/index.html      (interactive form, Web Worker isolation & key lifecycle)
#   http://localhost:8000/benchmark.html  (30-run browser benchmark + downloadable Fig. 2 SVG/PNG plots)

# Multi-seed leakage-abuse experiments (US Census prefix frequencies + auxiliary gender/sex LAA)
python experiments/bucket_leakage.py --n 20000 --seeds 20 --population census
```

## License

Licensed under Apache License, Version 2.0 ([LICENSE](LICENSE)).
