// First encryption of existing plaintext data: reads a JSONL export of the plaintext columns,
// writes a JSONL file with the encrypted values and the search labels, ready to be imported
// into the database. Columns that are not listed in fields.json are copied unchanged (the
// clear columns kept for statistics).
//
// Usage: node admin/encrypt-records.mjs --admin <adminId> --records plain.jsonl --fields fields.json
//        --out encrypted.jsonl [--state dir] [--master file]
//
// The record id (idField in fields.json) is bound into every ciphertext as recordId: the
// application must pass exactly the same string when it decrypts.

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { api, parseArgs, die, stateDir, readJson, readMaster, openDekAsAdmin, usersPath } from "./lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.admin || !args.records || !args.fields || !args.out) {
  die("usage: node admin/encrypt-records.mjs --admin <adminId> --records plain.jsonl --fields fields.json --out encrypted.jsonl");
}
const state = stateDir(args);
const outPath = path.resolve(args.out);
if (fs.existsSync(outPath)) die(`${outPath} already exists`);
const cfg = readJson(path.resolve(args.fields));
const idField = cfg.idField ?? "id";
const fields = cfg.fields ?? die("fields.json needs a \"fields\" object");

const master = readMaster(args, state);
const { dek } = await openDekAsAdmin(args, state, master, readJson(usersPath(state)));

const tmp = `${outPath}.tmp-${process.pid}`;
const sink = fs.createWriteStream(tmp, { mode: 0o600 });
const errors = [];
let records = 0, values = 0;
const lines = readline.createInterface({ input: fs.createReadStream(path.resolve(args.records)), crlfDelay: Infinity });
for await (const line of lines) {
  if (!line.trim()) continue;
  const rec = JSON.parse(line);
  records++;
  if (rec[idField] === undefined || rec[idField] === null) { errors.push(`line ${records}: missing "${idField}"`); continue; }
  const id = String(rec[idField]);
  const o = { ...rec };
  for (const [field, f] of Object.entries(fields)) {
    const v = rec[field];
    if (v === null || v === undefined || v === "") continue;
    if (typeof v !== "string") { errors.push(`${id}.${field}: not a string`); continue; }
    if (/^v[23]\./.test(v)) { errors.push(`${id}.${field}: looks already encrypted`); continue; }
    try {
      const ct = api.encryptText(dek, v, f.prefLen ?? 0, field, id);
      if (api.decryptText(dek, ct, field, id) !== v) throw new Error("round-trip mismatch");
      o[field] = ct;
      if (f.tag) o[f.tag.column ?? `${field}_tag`] = api.searchTag(dek, v, f.tag.prefLen, field, f.tag.bits);
      values++;
    } catch (e) {
      errors.push(`${id}.${field}: ${e.message}`);
    }
  }
  sink.write(JSON.stringify(o) + "\n");
}
await new Promise((r) => sink.end(r));
if (errors.length) {
  fs.rmSync(tmp, { force: true });
  console.error(`${errors.length} error(s); nothing was written. First ones:`);
  errors.slice(0, 10).forEach((e) => console.error("  " + e));
  process.exit(2);
}
fs.renameSync(tmp, outPath);
console.log(`Done: ${records} records, ${values} values encrypted -> ${outPath}`);
