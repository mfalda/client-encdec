// Initial key/slot generation and bulk database encryption in Node.js
// using the same WebAssembly module (with an encrypt/decrypt/validate cycle per entry).
//
// Run with: node init_db.mjs

import fs from "fs";
import {
  initSync,
  generateDek,
  generateSecret,
  createSlot,
  openSlot,
  encryptText,
  decryptText,
  searchToken,
} from "./pkg/client_encdec.js";

const wasmBytes = fs.readFileSync(new URL("./pkg/client_encdec_bg.wasm", import.meta.url));
initSync(wasmBytes);

const PREF_LEN = 3;

// 1. Generate the server secret (kept outside the database) and the random 256-bit DEK
const secret = generateSecret();
const dek = generateDek();
console.log("Server secret (keep outside DB):", secret);
console.log("Database DEK (never stored in clear):", dek);

// 2. Create per-user slots for initial authorized users
const initialUsers = [
  { userId: "alice", password: "correct horse battery staple" },
  { userId: "bob", password: "tr0ub4dor&3-long-passphrase" },
];

const slots = {};
for (const u of initialUsers) {
  const slot = createSlot(u.password, secret, u.userId, dek);
  // Validate slot unwrapping
  const unwrapped = openSlot(u.password, secret, u.userId, slot);
  if (unwrapped !== dek) {
    throw new Error(`Slot validation failed for user ${u.userId}`);
  }
  slots[u.userId] = slot;
  console.log(`Slot for ${u.userId}: ${slot}`);
}

// 3. Initial encryption of entries with full encryption/decryption/validation cycle
const records = [
  { id: 1, firstname: "Mary", surname: "Willis", state: "NY" },
  { id: 2, firstname: "Marion", surname: "Wilson", state: "WA" },
  { id: 3, firstname: "Martin", surname: "Wright", state: "NY" },
];

const encryptedRecords = records.map((rec) => {
  const out = { id: rec.id };
  for (const field of ["firstname", "surname", "state"]) {
    const plain = rec[field];
    const ct = encryptText(dek, plain, PREF_LEN, field);
    // Validation cycle: decrypt and verify equality + prefix search token
    const recovered = decryptText(dek, ct, field);
    const token = searchToken(dek, plain, PREF_LEN, field);
    if (recovered !== plain || !ct.startsWith(token)) {
      throw new Error(`Validation failed on record ${rec.id}, field ${field}`);
    }
    out[field] = ct;
  }
  return out;
});

console.log("\nEncrypted and validated records:");
console.log(JSON.stringify(encryptedRecords, null, 2));
