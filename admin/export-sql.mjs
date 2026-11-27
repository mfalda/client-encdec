// Turns the files written by the other scripts into SQL for MariaDB / MySQL (InnoDB), so that
// nobody has to copy long strings by hand. It only PRINTS statements; it never connects to a
// database. Review the output, then run it, e.g.:   mariadb mydb < import.sql
//
// Usage:
//   node admin/export-sql.mjs [--users users.json] [--escrow escrow.json]
//        [--records records.jsonl --table patients [--key id]]
//        [--users-table encdec_users] [--escrow-table encdec_escrow] [--no-transaction] > import.sql
//
//   --users    one row per user: user_id, public_key, uslot2, wrap2   (INSERT ... ON DUPLICATE KEY UPDATE)
//   --escrow   one row: id, public_key, wrap2                            (same)
//   --records  one UPDATE per line of the JSON Lines file, WHERE <key> = <the line's key value>;
//              every other key of the line is a column to set (ciphertexts, <field>_tag, ...)
// Everything is wrapped in START TRANSACTION ... COMMIT (one run = one transaction; for several record tables
// use --no-transaction and add START TRANSACTION / COMMIT yourself). The tables are created by the statements
// given in the README ("Where the data goes"); this script does not create them.

import fs from "node:fs";
import { parseArgs, die, readJson } from "./lib.mjs";

const args = parseArgs(process.argv.slice(2), ["no-transaction"]);
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const ident = (s, what) => { if (!IDENT.test(s ?? "")) die(`${what} must match ${IDENT}: ${JSON.stringify(s)}`); return "`" + s + "`"; };

// Plain text made only of characters that need no escaping goes in as 'text'; anything else is sent
// as CONVERT(X'hex' USING utf8mb4), which does not depend on the server's backslash-escape mode.
const SAFE = /^[A-Za-z0-9 ._|=,:@\/+-]*$/;
export function lit(v) {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "boolean") return v ? "1" : "0";
  if (typeof v === "number") { if (!Number.isFinite(v)) die(`not a finite number: ${v}`); return String(v); }
  if (typeof v !== "string") die(`unsupported value type: ${typeof v}`);
  return SAFE.test(v) ? `'${v}'` : `CONVERT(X'${Buffer.from(v, "utf8").toString("hex")}' USING utf8mb4)`;
}

if (!args.users && !args.escrow && !args.records) die("give at least one of --users, --escrow, --records");
const out = args["no-transaction"] ? [] : ["START TRANSACTION;"];

function upsert(table, cols, rows) {
  const names = cols.map((c) => ident(c, "column"));
  for (const r of rows) {
    out.push(
      `INSERT INTO ${ident(table, "table")} (${names.join(", ")}) VALUES (${r.map(lit).join(", ")})\n  ON DUPLICATE KEY UPDATE ` +
      names.slice(1).map((n) => `${n} = VALUES(${n})`).join(", ") + ";");
  }
}

if (args.users) {
  const users = readJson(args.users);
  const rows = Object.entries(users).map(([id, u]) => {
    for (const k of ["publicKey", "privateSlot", "wrappedDek"]) if (typeof u[k] !== "string") die(`user ${id}: missing ${k}`);
    return [id, u.publicKey, u.privateSlot, u.wrappedDek];
  });
  upsert(args["users-table"] ?? "encdec_users", ["user_id", "public_key", "uslot2", "wrap2"], rows);
}
if (args.escrow) {
  const e = readJson(args.escrow);
  for (const k of ["id", "publicKey", "wrappedDek"]) if (typeof e[k] !== "string") die(`escrow: missing ${k}`);
  upsert(args["escrow-table"] ?? "encdec_escrow", ["id", "public_key", "wrap2"], [[e.id, e.publicKey, e.wrappedDek]]);
}
if (args.records) {
  if (!args.table) die("--records needs --table");
  const key = args.key ?? "id";
  const lines = fs.readFileSync(args.records, "utf8").split(/\r?\n/).filter((l) => l.trim() !== "");
  lines.forEach((line, n) => {
    let o;
    try { o = JSON.parse(line); } catch { die(`${args.records} line ${n + 1}: not valid JSON`); }
    if (o === null || typeof o !== "object" || Array.isArray(o) || !(key in o)) die(`${args.records} line ${n + 1}: no "${key}" key`);
    const sets = Object.entries(o).filter(([c]) => c !== key).map(([c, v]) => `${ident(c, "column")} = ${lit(v)}`);
    if (sets.length === 0) die(`${args.records} line ${n + 1}: nothing to set besides "${key}"`);
    out.push(`UPDATE ${ident(args.table, "table")} SET ${sets.join(", ")} WHERE ${ident(key, "key")} = ${lit(o[key])};`);
  });
}
if (!args["no-transaction"]) out.push("COMMIT;");
process.stdout.write(out.join("\n") + "\n");
