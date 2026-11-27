// End-to-end test of the administration scripts (admin/*.mjs) on a throw-away state folder:
// init -> add users -> encrypt sample records -> full DEK rotation with a revoked user ->
// recovery from escrow shares. Run from the repository root: node tests/admin_flow.mjs
// The records are fixed (no randomness in the test data); keys, nonces and salts are random.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { api, LIB_VERSION } from "../admin/lib.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "encdec-admin-"));
const state = path.join(tmp, "state");
const PASS = { alice: "alice-long-passphrase", bob: "bob-long-passphrase!", carol: "carol-long-passphrase", dave: "dave-long-passphrase!" };

function run(script, argv, env = {}) {
  return spawnSync(process.execPath, [path.join(root, "admin", script), ...argv], {
    cwd: root, encoding: "utf8", env: { ...process.env, ENCDEC_ADMIN_PASSPHRASE: PASS.alice, ...env },
  });
}
const ok = (r, what) => assert.equal(r.status, 0, `${what} failed: ${r.stderr}`);
const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const openAs = (user, st, dek = null) => {
  const master = fs.readFileSync(path.join(state, "master.secret"), "utf8").trim();
  const u = readJson(path.join(st, "users.json"))[user];
  return api.openUserSlot(PASS[user], api.deriveUserPepper(master, user), user, u.privateSlot, u.wrappedDek);
};
console.log(`client-encdec ${LIB_VERSION}, node ${process.version}, temp ${tmp}`);

// 1. init + two more users
ok(run("init.mjs", ["--admin", "alice", "--state", state, "--threshold", "2", "--shares", "3"]), "init");
ok(run("add-user.mjs", ["--admin", "alice", "--user", "bob", "--state", state], { ENCDEC_NEW_PASSPHRASE: PASS.bob }), "add bob");
ok(run("add-user.mjs", ["--admin", "alice", "--user", "carol", "--state", state], { ENCDEC_NEW_PASSPHRASE: PASS.carol }), "add carol");
assert.notEqual(run("add-user.mjs", ["--admin", "alice", "--user", "bob", "--state", state], { ENCDEC_NEW_PASSPHRASE: "another-passphrase" }).status, 0, "duplicate user must be refused");
assert.notEqual(run("add-user.mjs", ["--admin", "alice", "--user", "eve", "--state", state], { ENCDEC_ADMIN_PASSPHRASE: "wrong-passphrase-xx", ENCDEC_NEW_PASSPHRASE: "eve-long-passphrase" }).status, 0, "wrong admin passphrase must be refused");
const dek1 = openAs("alice", state);
assert.equal(openAs("bob", state), dek1);
assert.equal(openAs("carol", state), dek1);
assert.equal(fs.readdirSync(path.join(state, "escrow-shares")).length, 3);
assert.ok(!fs.readFileSync(path.join(state, "users.json"), "utf8").includes(dek1), "the DEK must not be stored in clear");

// 2. sample table: plaintext -> admin/encrypt-records.mjs (Mode 2 labels for names, Mode 1 for state)
const names = [["Maria", "Rossi"], ["Giuseppe", "Bianchi"], ["Zoë", "D'Angelo"], ["Anna Maria", "Esposito"], ["Luca", "Rossi"], ["Àlessandro", "Russo"]];
const plainRows = [];
for (let i = 0; i < 30; i++) {
  const [fn, sn] = names[i % names.length];
  plainRows.push({ id: `p-${String(i + 1).padStart(3, "0")}`, firstname: fn, surname: sn, state: i % 2 ? "NY" : "WA", sex: i % 2 ? "F" : "M" }); // "sex" stays in clear
}
const cfg = {
  idField: "id",
  fields: {
    firstname: { prefLen: 0, tag: { column: "firstname_tag", prefLen: 3, bits: 6 } },
    surname: { prefLen: 0, tag: { column: "surname_tag", prefLen: 3, bits: 6 } },
    state: { prefLen: 3 },
  },
};
const plainPath = path.join(tmp, "plain.jsonl"), encPath = path.join(tmp, "encrypted.jsonl");
fs.writeFileSync(plainPath, plainRows.map((r) => JSON.stringify(r)).join("\n") + "\n");
fs.writeFileSync(path.join(tmp, "fields.json"), JSON.stringify(cfg));
ok(run("encrypt-records.mjs", ["--admin", "alice", "--records", plainPath, "--fields", path.join(tmp, "fields.json"), "--out", encPath, "--state", state]), "encrypt-records");
const rows = fs.readFileSync(encPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
rows.forEach((r, i) => {
  assert.equal(api.decryptText(dek1, r.surname, "surname", r.id), plainRows[i].surname);
  assert.equal(r.sex, plainRows[i].sex);
  assert.equal(r.surname_tag, api.searchTag(dek1, plainRows[i].surname, 3, "surname", 6));
});
assert.equal(run("encrypt-records.mjs", ["--admin", "alice", "--records", encPath, "--fields", path.join(tmp, "fields.json"), "--out", path.join(tmp, "twice.jsonl"), "--state", state]).status, 2, "values already encrypted must be refused");
const recPath = encPath, cfgPath = path.join(tmp, "fields.json");
const base = ["--admin", "alice", "--records", recPath, "--fields", cfgPath, "--state", state];

// 3. null controls: nothing must be written on wrong passphrase or tampered data
const outBad = path.join(tmp, "out-bad");
assert.notEqual(run("rotate-dek.mjs", [...base, "--out", outBad], { ENCDEC_ADMIN_PASSPHRASE: "wrong-passphrase-xx" }).status, 0);
assert.ok(!fs.existsSync(outBad), "no output on wrong passphrase");
const swapped = rows.map((r) => ({ ...r }));
[swapped[0].surname, swapped[1].surname] = [swapped[1].surname, swapped[0].surname]; // row-swap attack
fs.writeFileSync(path.join(tmp, "swapped.jsonl"), swapped.map((r) => JSON.stringify(r)).join("\n") + "\n");
const rs = run("rotate-dek.mjs", ["--admin", "alice", "--records", path.join(tmp, "swapped.jsonl"), "--fields", cfgPath, "--state", state, "--out", outBad]);
assert.equal(rs.status, 2, "swapped values must abort the rotation");
assert.ok(!fs.existsSync(outBad), "no output when a value fails to decrypt");

// 4. real rotation, revoking carol
const out = path.join(tmp, "out");
const r = run("rotate-dek.mjs", [...base, "--revoke", "carol", "--new-escrow", "2,3", "--out", out]);
ok(r, "rotate");
const users2 = readJson(path.join(out, "users.json"));
assert.deepEqual(Object.keys(users2).sort(), ["alice", "bob"]);
const dek2 = openAs("alice", out);
assert.notEqual(dek2, dek1);
assert.equal(openAs("bob", out), dek2, "bob opens the new DEK with his old passphrase");

const newRows = fs.readFileSync(path.join(out, "records.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
assert.equal(newRows.length, rows.length);
newRows.forEach((n, i) => {
  const o = rows[i];
  for (const f of ["firstname", "surname", "state"]) {
    const plain = api.decryptText(dek1, o[f], f, o.id);
    assert.equal(api.decryptText(dek2, n[f], f, o.id), plain, `${o.id}.${f} keeps its plaintext`); // positive control
    assert.throws(() => api.decryptText(dek1, n[f], f, o.id), /./, `${o.id}.${f}: the old DEK must fail`);       // revoked DEK
    assert.throws(() => api.decryptText(dek2, n[f], f, o.id + "#"), /./, `${o.id}.${f}: bound to the record`);   // null control
    assert.notEqual(n[f], o[f], "fresh ciphertext");
    if (cfg.fields[f].tag) {
      const t = cfg.fields[f].tag;
      assert.equal(n[t.column], api.searchTag(dek2, plain, t.prefLen, f, t.bits), "label recomputed under the new DEK");
    }
  }
  assert.equal(n.sex, o.sex, "clear columns are untouched");
});
const report = readJson(path.join(out, "REPORT.json"));
assert.equal(report.records, 30);
assert.equal(report.encryptedValuesRewritten, 90);
assert.equal(report.libVersion, LIB_VERSION);

// carol (revoked) cannot open anything from the new state, and her old wrap opens only the old DEK
const carol = readJson(path.join(state, "users.json")).carol;
const master = fs.readFileSync(path.join(state, "master.secret"), "utf8").trim();
const carolDek = api.openUserSlot(PASS.carol, api.deriveUserPepper(master, "carol"), "carol", carol.privateSlot, carol.wrappedDek);
assert.equal(carolDek, dek1);
assert.throws(() => api.decryptText(carolDek, newRows[0].surname, "surname", newRows[0].id), /./, "carol's DEK is useless after the rotation");

// 5. install the new state; the OLD shares must not recover anything now, the NEW ones must
fs.copyFileSync(path.join(out, "users.json"), path.join(state, "users.json"));
fs.copyFileSync(path.join(out, "escrow.json"), path.join(state, "escrow.json"));
const oldSh = (i) => path.join(state, "escrow-shares", `share-${i}.txt`);
const newSh = (i) => path.join(out, "escrow-shares", `share-${i}.txt`);
assert.notEqual(run("recover.mjs", ["--shares", `${oldSh(1)},${oldSh(3)}`, "--user", "dave", "--state", state], { ENCDEC_NEW_PASSPHRASE: PASS.dave }).status, 0, "old shares must be useless after --new-escrow");
assert.notEqual(run("recover.mjs", ["--shares", newSh(1), "--user", "dave", "--state", state], { ENCDEC_NEW_PASSPHRASE: PASS.dave }).status, 0, "one share must not recover the DEK");
ok(run("recover.mjs", ["--shares", `${newSh(1)},${newSh(3)}`, "--user", "dave", "--state", state], { ENCDEC_NEW_PASSPHRASE: PASS.dave }), "recover");
assert.equal(openAs("dave", state), dek2, "recovered DEK equals the rotated DEK");

// 6. the pepper script agrees with the library
const pp = run("pepper.mjs", ["alice", "--state", state]);
ok(pp, "pepper");
assert.equal(pp.stdout.trim(), api.deriveUserPepper(master, "alice"));

// 7. SQL export: users, escrow and records become INSERT/UPDATE statements in one transaction
const sqlRec = path.join(tmp, "sql-records.jsonl");
fs.writeFileSync(sqlRec, [
  JSON.stringify({ id: "p-1", surname: "v3..aa.bb", surname_tag: "1d", note: "O'Brien \\ \n" }),
  JSON.stringify({ id: "p-2", surname: "v3..cc.dd", surname_tag: "02", note: null }),
].join("\n") + "\n");
const exp = (extra) => spawnSync(process.execPath, [path.join(root, "admin", "export-sql.mjs"), ...extra], { cwd: root, encoding: "utf8" });
const sqlOut = exp(["--users", path.join(state, "users.json"), "--escrow", path.join(state, "escrow.json"), "--records", sqlRec, "--table", "patients"]);
ok(sqlOut, "export-sql");
const nUsers = Object.keys(readJson(path.join(state, "users.json"))).length;
assert.ok(sqlOut.stdout.startsWith("START TRANSACTION;\n") && sqlOut.stdout.endsWith("COMMIT;\n"));
assert.equal(sqlOut.stdout.split("\n").filter((l) => l.startsWith("INSERT INTO `encdec_users`")).length, nUsers);
assert.equal(sqlOut.stdout.split("\n").filter((l) => l.startsWith("INSERT INTO `encdec_escrow`")).length, 1);
assert.equal(sqlOut.stdout.split("\n").filter((l) => l.startsWith("UPDATE `patients`")).length, 2);
assert.ok(sqlOut.stdout.includes("`surname_tag` = '1d'") && sqlOut.stdout.includes("`note` = NULL"));
assert.ok(!sqlOut.stdout.includes("O'Brien"), "a value with a quote or backslash must not appear as plain text");
assert.ok(sqlOut.stdout.includes("CONVERT(X'" + Buffer.from("O'Brien \\ \n").toString("hex") + "' USING utf8mb4)"));
assert.notEqual(exp(["--records", sqlRec, "--table", "patients; DROP TABLE x"]).status, 0, "bad table name must be refused");
assert.notEqual(exp(["--records", sqlRec, "--table", "patients", "--key", "missing"]).status, 0, "records without the key must be refused");
assert.equal(exp(["--records", sqlRec, "--table", "patients", "--no-transaction"]).stdout.includes("TRANSACTION"), false);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("admin flow: all checks passed");
