// Initial key/identity generation, escrow setup, and bulk database encryption in Node.js
// using the client-encdec v3 WebAssembly module.
//
// Run with: node init_db.mjs

import fs from "fs";
import {
  initSync,
  generateDek,
  generateSecret,
  deriveUserPepper,
  createUserIdentity,
  wrapDekForUser,
  openUserSlot,
  generateEscrowKeypair,
  openEscrowWrap,
  splitSecret,
  combineShares,
  encryptText,
  decryptText,
  searchTag,
} from "./pkg/client_encdec.js";

const wasmBytes = fs.readFileSync(new URL("./pkg/client_encdec_bg.wasm", import.meta.url));
initSync(wasmBytes);

const PREF_LEN = 3;
const TAG_BITS = 6;

// 1. Server master secret (never leaves the server) and random 256-bit DEK
const masterSecret = generateSecret();
const dek = generateDek();
console.log("Server master secret (keep ONLY on server):", masterSecret);
console.log("Database DEK (never stored in clear):", dek);

// 2. Asymmetric per-user identities + per-user peppers (enables revocation without knowing other passwords)
const initialUsers = [
  { userId: "alice", password: "correct horse battery staple" },
  { userId: "bob", password: "tr0ub4dor&3-long-passphrase" },
];

for (const u of initialUsers) {
  const userPepper = deriveUserPepper(masterSecret, u.userId);
  const { publicKey, privateSlot } = JSON.parse(createUserIdentity(u.password, userPepper, u.userId));
  const wrappedDek = wrapDekForUser(dek, publicKey, u.userId);
  const unwrapped = openUserSlot(u.password, userPepper, u.userId, privateSlot, wrappedDek);
  if (unwrapped !== dek) throw new Error(`Validation failed for ${u.userId}`);
  console.log(`User ${u.userId}: pk=${publicKey.slice(0, 16)}... slot=${privateSlot.slice(0, 32)}...`);
}

// 3. Offline recovery escrow (2-of-3 Shamir's Secret Sharing)
const escrow = JSON.parse(generateEscrowKeypair());
const escrowWrap = wrapDekForUser(dek, escrow.publicKey, "hospital-escrow");
const shares = splitSecret(escrow.secretKey, 2, 3);
const recoveredSk = combineShares([shares[0], shares[2]]);
if (openEscrowWrap(recoveredSk, "hospital-escrow", escrowWrap) !== dek) {
  throw new Error("Escrow recovery validation failed");
}
console.log(`Escrow recovery verified (2-of-3 shares generated).`);

// 4. Bulk encryption using recommended v3 mode: prefLen=0 + recordId binding + searchTag
const records = [
  { id: "p-001", firstname: "Mary", surname: "Willis", state: "NY" },
  { id: "p-002", firstname: "Marion", surname: "Wilson", state: "WA" },
  { id: "p-003", firstname: "Martin", surname: "Wright", state: "NY" },
];

const encryptedRecords = records.map((rec) => {
  const out = { id: rec.id };
  for (const field of ["firstname", "surname", "state"]) {
    const plain = rec[field];
    const ct = encryptText(dek, plain, 0, field, rec.id);
    const tag = searchTag(dek, plain, PREF_LEN, field, TAG_BITS);
    const recovered = decryptText(dek, ct, field, rec.id);
    if (recovered !== plain) throw new Error(`Validation failed on ${rec.id}.${field}`);
    out[field] = ct;
    out[`${field}_tag`] = tag;
  }
  return out;
});

console.log("\nEncrypted and validated v3 records:");
console.log(JSON.stringify(encryptedRecords, null, 2));
