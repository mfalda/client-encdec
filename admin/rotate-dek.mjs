// Full reset after a (suspected) violation of the DEK, or to revoke users:
// generates a NEW DEK, re-encrypts every record, recomputes every search label, wraps the new
// DEK for the users that remain (using only their public keys: nobody's passphrase is needed
// except the administrator's) and for the escrow key.
//
// Nothing is changed in place: the results go to --out. Import them into the database in ONE
// transaction, then replace the state folder's users.json and escrow.json with the new ones.
//
// Usage:
//   node admin/rotate-dek.mjs --admin <adminId> --records records.jsonl --fields fields.json
//        [--revoke bob,carol] [--shares share-1.txt,share-3.txt] [--new-escrow 2,3] [--state dir] [--out dir]
//
// records.jsonl : one JSON object per line, e.g. {"id":"p-001","surname":"v3...","surname_tag":"1d"}
// fields.json   : which keys are encrypted and how, see admin/fields.example.json
// --new-escrow  : also create a NEW escrow key (t,n) with new shares in <out>/escrow-shares; use it when
//                 custodians or share files may be compromised (the old shares then become useless)
// --shares      : recover the OLD DEK from escrow shares instead of the administrator's passphrase
//                 (use it when no administrator can unlock). The administrator is still asked for a
//                 passphrase to check the new wrap.

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  api, parseArgs, die, stateDir, readJson, writeJson, readMaster, openDekAsAdmin, dekFromShares,
  askSecret, usersPath, escrowPath, LIB_VERSION,
} from "./lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.admin || !args.records || !args.fields) {
  die("usage: node admin/rotate-dek.mjs --admin <adminId> --records records.jsonl --fields fields.json [--revoke a,b] [--shares f1,f2] [--out dir]");
}
const state = stateDir(args);
const out = path.resolve(args.out ?? path.join(state, "rotated"));
if (fs.existsSync(out) && fs.readdirSync(out).length) die(`${out} is not empty: choose another --out`);

const master = readMaster(args, state);
const users = readJson(usersPath(state));
const escrow = readJson(escrowPath(state));
const cfg = readJson(path.resolve(args.fields));
const idField = cfg.idField ?? "id";
const fields = cfg.fields ?? die("fields.json needs a \"fields\" object");
const revoked = new Set((args.revoke ?? "").split(",").map((s) => s.trim()).filter(Boolean));
if (!users[args.admin]) die(`administrator "${args.admin}" not found in ${usersPath(state)}`);
for (const r of revoked) if (!users[r]) die(`--revoke: unknown user "${r}"`);
if (revoked.has(args.admin)) die("the administrator running the rotation cannot revoke themselves");

// 1. the OLD dek
let oldDek, adminPass;
if (args.shares) {
  oldDek = dekFromShares(escrow, args.shares.split(","));
  adminPass = await askSecret(`Passphrase of ${args.admin} (to check the new wrap): `, "ENCDEC_ADMIN_PASSPHRASE");
} else {
  ({ dek: oldDek, pass: adminPass } = await openDekAsAdmin(args, state, master, users));
}

// 2. the NEW dek, held in memory only
const newDek = api.generateDek();
if (newDek === oldDek) die("internal error: the new DEK equals the old one");

// 3. re-encrypt every record
const tmpRecords = path.join(out, "records.jsonl.tmp");
fs.mkdirSync(out, { recursive: true });
const sink = fs.createWriteStream(tmpRecords, { mode: 0o600 });
const errors = [];
let records = 0, values = 0, controls = 0;
const lines = readline.createInterface({ input: fs.createReadStream(path.resolve(args.records)), crlfDelay: Infinity });
for await (const line of lines) {
  if (!line.trim()) continue;
  const rec = JSON.parse(line);
  records++;
  if (rec[idField] === undefined || rec[idField] === null) { errors.push(`line ${records}: missing "${idField}"`); continue; }
  const id = String(rec[idField]); // must be the same string used as recordId at encryption time
  const o = { ...rec };
  for (const [field, f] of Object.entries(fields)) {
    const ct = rec[field];
    if (ct === null || ct === undefined || ct === "") continue;
    try {
      const plain = api.decryptText(oldDek, ct, field, id);
      const ct2 = api.encryptText(newDek, plain, f.prefLen ?? 0, field, id);
      if (api.decryptText(newDek, ct2, field, id) !== plain) throw new Error("round-trip mismatch");
      o[field] = ct2;
      if (f.tag) o[f.tag.column ?? `${field}_tag`] = api.searchTag(newDek, plain, f.tag.prefLen, field, f.tag.bits);
      values++;
      if (controls < 50) { // negative controls on the first 50 values
        controls++;
        let rejectedOld = false, rejectedId = false;
        try { api.decryptText(oldDek, ct2, field, id); } catch { rejectedOld = true; }
        try { api.decryptText(newDek, ct2, field, id + "#"); } catch { rejectedId = true; }
        if (!rejectedOld) errors.push(`${id}.${field}: the OLD dek still opens the new value`);
        if (!rejectedId) errors.push(`${id}.${field}: the new value is not bound to its recordId`);
      }
    } catch (e) {
      errors.push(`${id}.${field}: ${e.message}`);
    }
  }
  sink.write(JSON.stringify(o) + "\n");
}
await new Promise((r) => sink.end(r));
if (errors.length) {
  fs.rmSync(out, { recursive: true, force: true });
  console.error(`${errors.length} error(s); nothing was written. First ones:`);
  errors.slice(0, 10).forEach((e) => console.error("  " + e));
  console.error("Typical causes: a value already re-encrypted, a record id different from the one used at encryption, or tampered data.");
  process.exit(2);
}
if (!values) { fs.rmSync(out, { recursive: true, force: true }); die("no encrypted value found: check fields.json and the records file"); }
fs.renameSync(tmpRecords, path.join(out, "records.jsonl"));

// 4. wrap the new DEK for the remaining users and for the escrow key
const keptUsers = {};
for (const [id, u] of Object.entries(users)) {
  if (revoked.has(id)) continue;
  keptUsers[id] = { ...u, wrappedDek: api.wrapDekForUser(newDek, u.publicKey, id) };
}
const adminPepper = api.deriveUserPepper(master, args.admin);
const a = keptUsers[args.admin];
if (api.openUserSlot(adminPass, adminPepper, args.admin, a.privateSlot, a.wrappedDek) !== newDek) {
  fs.rmSync(out, { recursive: true, force: true });
  die("self-check failed: the administrator cannot open the new wrap");
}
let newEscrow = { ...escrow, wrappedDek: api.wrapDekForUser(newDek, escrow.publicKey, escrow.id) };
if (args["new-escrow"]) {
  const [t, n] = args["new-escrow"].split(",").map(Number);
  if (!(Number.isInteger(t) && Number.isInteger(n) && t >= 2 && n >= t && n <= 255)) die("--new-escrow needs t,n with 2 <= t <= n <= 255");
  const kp = JSON.parse(api.generateEscrowKeypair());
  const shares = api.splitSecret(kp.secretKey, t, n);
  const wrap = api.wrapDekForUser(newDek, kp.publicKey, escrow.id);
  if (api.openEscrowWrap(api.combineShares(shares.slice(n - t)), escrow.id, wrap) !== newDek) die("self-check failed for the new escrow");
  newEscrow = { id: escrow.id, publicKey: kp.publicKey, wrappedDek: wrap, threshold: t, shares: n, libVersion: LIB_VERSION };
  shares.forEach((sh, i) => {
    const f = path.join(out, "escrow-shares", `share-${i + 1}.txt`);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, sh + "\n", { mode: 0o400 });
  });
}

writeJson(path.join(out, "users.json"), keptUsers);
writeJson(path.join(out, "escrow.json"), newEscrow);
writeJson(path.join(out, "REPORT.json"), {
  date: new Date().toISOString(), node: process.version, libVersion: LIB_VERSION,
  records, encryptedValuesRewritten: values, negativeControls: controls,
  usersKept: Object.keys(keptUsers), usersRevoked: [...revoked], errors: 0,
});

console.log(`Done: ${records} records, ${values} values re-encrypted, labels recomputed, ${controls} negative controls passed.`);
console.log(`Users kept: ${Object.keys(keptUsers).join(", ")}${revoked.size ? `; revoked: ${[...revoked].join(", ")}` : ""}`);
console.log(`Output in ${out}. Next steps:`);
console.log("  1. In ONE database transaction replace the records, the users' wrap2 and the escrow wrap with the new ones.");
console.log("  2. Replace users.json and escrow.json in the state folder with the new files.");
console.log("  3. Tell clients to drop their Mode 3 local index (it was encrypted under the old DEK); they rebuild it at the next login.");
console.log("  4. Destroy or re-encrypt the OLD backups: anything saved before the rotation still opens with the old DEK.");
if (args["new-escrow"]) console.log("  5. Give the NEW share files to the custodians, delete them from the server, and destroy the old shares.");
