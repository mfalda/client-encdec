// Mode 3 index inside the Web Worker (js/encdec-worker.js), run in Node.js.
// The worker is loaded as a module with a stand-in `self`; the WebAssembly package is initialised
// beforehand with initSync, so the worker's own init() returns at once.
//
// Checks: the index ops refuse to run while locked; rows are decrypted and searched in the worker;
// no message to the page contains the DEK; lock drops the plaintext index; the encrypted export
// can be imported again after a new unlock; a row moved to another record id is rejected.
// IndexedDB (indexSave / indexLoad) is not available in Node.js and is not covered here.
//
// Usage: node tests/worker_index.mjs   (after wasm-pack build --target web --release)

import assert from "node:assert/strict";
import fs from "node:fs";
import * as api from "../pkg/client_encdec.js";

api.initSync({ module: fs.readFileSync(new URL("../pkg/client_encdec_bg.wasm", import.meta.url)) });

const sent = [];
const pending = new Map();
globalThis.self = {
  crypto: globalThis.crypto, // the random generator of the package looks for self.crypto
  postMessage(msg) {
    sent.push(JSON.stringify(msg));
    pending.get(msg.id)?.(msg);
  },
};
await import("../js/encdec-worker.js");

let seq = 0;
function call(op, payload) {
  const id = ++seq;
  return new Promise((resolve, reject) => {
    pending.set(id, (m) => (m.ok ? resolve(m.result) : reject(new Error(m.error))));
    self.onmessage({ data: { id, op, payload } });
  });
}

// --- a user and some encrypted rows, as the server would hold them ---
const dek = api.generateDek();
const userId = "7";
const password = "correct horse battery staple 42";
const pepper = api.deriveUserPepper(api.generateSecret(), userId);
const { publicKey, privateSlot } = JSON.parse(api.createUserIdentity(password, pepper, userId));
const wrappedDek = api.wrapDekForUser(dek, publicKey, userId);
const slot = { userPepper: pepper, userId, privateSlot, wrappedDek };

const people = [
  ["p-001", "Mário", "Rossi"],
  ["p-002", "Maria", "Bianchi"],
  ["p-003", "Luca", "Marino"],
  ["p-004", "Anna", "De Marchi"],
];
const enc = (field, value, id) => api.encryptText(dek, value, 0, field, id);
const rows = people.map(([id, firstname, surname], i) => ({
  id,
  updatedAt: 100 + i,
  fields: { firstname: enc("firstname", firstname, id), surname: enc("surname", surname, id) },
}));

// --- locked: nothing works ---
await assert.rejects(call("indexIngest", { indexName: "t", rows }), /locked/);
await assert.rejects(call("unlockUserSlot", { password: "wrong", ...slot }));
await assert.rejects(call("indexIngest", { indexName: "t", rows }), /locked/);

// --- unlocked: ingest, deletion, search ---
await call("unlockUserSlot", { password, ...slot });
let info = await call("indexIngest", { indexName: "t", rows });
assert.deepEqual(info, { indexName: "t", count: 4, lastSync: 103 });
info = await call("indexIngest", { indexName: "t", rows: [{ id: "p-004", updatedAt: 104, deleted: true }] });
assert.equal(info.count, 3);
assert.equal(info.lastSync, 104);

let hits = await call("indexSearch", { indexName: "t", queries: { firstname: "mar" } });
assert.deepEqual(hits.map((h) => h.id).sort(), ["p-001", "p-002"]); // accents and case ignored
assert.equal(hits.find((h) => h.id === "p-001").firstname, "Mário"); // original text returned
hits = await call("indexSearch", { indexName: "t", queries: { surname: "ari" }, mode: "substring" });
assert.deepEqual(hits.map((h) => h.id), ["p-003"]);
hits = await call("indexSearch", { indexName: "t", queries: { firstname: "mar", surname: "bia" } });
assert.deepEqual(hits.map((h) => h.id), ["p-002"]);
hits = await call("indexSearch", { indexName: "t", queries: { firstname: "mar" }, limit: 1 });
assert.equal(hits.length, 1);

// --- encrypted export, lock, re-import ---
const blob = await call("indexExport", { indexName: "t" });
assert.equal(typeof blob, "string");
assert.ok(!blob.includes("Rossi"));
await call("lock");
assert.equal((await call("indexInfo", { indexName: "t" })).count, 0, "lock must drop the plaintext index");
await assert.rejects(call("indexSearch", { indexName: "t", queries: { firstname: "mar" } }), /locked/);
await assert.rejects(call("indexImport", { indexName: "t", blob }), /locked/);
await call("unlockUserSlot", { password, ...slot });
info = await call("indexImport", { indexName: "t", blob });
assert.deepEqual(info, { indexName: "t", count: 3, lastSync: 104 });
assert.equal((await call("indexSearch", { indexName: "t", queries: { surname: "ross" } }))[0].id, "p-001");
await assert.rejects(call("indexImport", { indexName: "other", blob })); // blob bound to its index name

// --- a ciphertext moved to another record is rejected ---
const swapped = [{ id: "p-009", updatedAt: 200, fields: { firstname: rows[0].fields.firstname } }];
await assert.rejects(call("indexIngest", { indexName: "t", rows: swapped }));

// --- indexDrop ---
await call("indexDrop", { indexName: "t" });
assert.equal((await call("indexInfo", { indexName: "t" })).count, 0);

// --- the DEK never left the worker ---
assert.ok(sent.length > 10);
for (const m of sent) assert.ok(!m.includes(dek), "a message to the page contains the DEK");

console.log(`worker_index: ok (${sent.length} messages, none with the DEK)`);
