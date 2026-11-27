// Shared helpers for the administration scripts in this folder.
// Run them with Node.js >= 18 on the application server, from the repository root.
// Nothing here talks to the database: the scripts read and write JSON files that your
// application imports into (or exports from) its own tables.

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { randomInt } from "node:crypto";
import * as api from "../pkg/client_encdec.js";

api.initSync({
  module: fs.readFileSync(new URL("../pkg/client_encdec_bg.wasm", import.meta.url)),
});
export { api };

export const LIB_VERSION = JSON.parse(
  fs.readFileSync(new URL("../pkg/package.json", import.meta.url), "utf8")
).version;

export function die(msg, code = 1) {
  console.error(`error: ${msg}`);
  process.exit(code);
}

/** Minimal `--key value` / `--flag` parser. `flags` lists the options that take no value. */
export function parseArgs(argv, flags = []) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) {
      out._.push(a);
    } else if (flags.includes(a.slice(2))) {
      out[a.slice(2)] = true;
    } else {
      const v = argv[++i];
      if (v === undefined) die(`missing value for ${a}`);
      out[a.slice(2)] = v;
    }
  }
  return out;
}

export const stateDir = (args) => path.resolve(args.state ?? "encdec-state");

export function readJson(p) {
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch (e) {
    die(`cannot read ${p}: ${e.message}`);
  }
}

const stamp = () => new Date().toISOString().replace(/[:.]/g, "-");

/** Writes JSON atomically; an existing file is first copied to `<name>.bak-<timestamp>`. */
export function writeJson(p, obj, mode = 0o600) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  if (fs.existsSync(p)) fs.copyFileSync(p, `${p}.bak-${stamp()}`);
  const tmp = `${p}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + "\n", { mode });
  fs.renameSync(tmp, p);
}

/** Creates a new secret file (mode 0400); refuses to overwrite an existing one. */
export function writeNewSecretFile(p, text) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  try {
    fs.writeFileSync(p, text.endsWith("\n") ? text : text + "\n", { mode: 0o400, flag: "wx" });
  } catch (e) {
    if (e.code === "EEXIST") die(`${p} already exists: refusing to overwrite it`);
    throw e;
  }
}

/** Server master secret: from --master, $ENCDEC_MASTER_FILE or <state>/master.secret. */
export function readMaster(args, state) {
  const p = path.resolve(args.master ?? process.env.ENCDEC_MASTER_FILE ?? path.join(state, "master.secret"));
  if (!fs.existsSync(p)) die(`master secret file not found: ${p}`);
  if (process.platform !== "win32" && (fs.statSync(p).mode & 0o077)) {
    console.error(`warning: ${p} is readable by group or others (use chmod 400)`);
  }
  const s = fs.readFileSync(p, "utf8").trim().toLowerCase();
  if (!/^[0-9a-f]{32,}$/.test(s)) die(`${p} does not contain a hex secret of at least 16 bytes`);
  return s;
}

/**
 * Reads a passphrase without echo from the terminal. Without a terminal it falls back to
 * the environment variable `envName` (less safe: environments can be read by other processes).
 */
export async function askSecret(prompt, envName) {
  if (envName && process.env[envName]) return process.env[envName];
  if (!process.stdin.isTTY) die(`no terminal available: set ${envName}`);
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    let muted = false;
    rl._writeToOutput = (s) => { if (!muted) process.stdout.write(s); };
    rl.question(prompt, (v) => { rl.close(); process.stdout.write("\n"); resolve(v); });
    muted = true;
  });
}

export function checkPassphrase(p, who) {
  if (typeof p !== "string" || p.length < 12) die(`the passphrase of ${who} must be at least 12 characters`);
}

/** Random one-time passphrase, 4 groups of 5 characters (about 99 bits). */
export function generatePassphrase() {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const group = () => Array.from({ length: 5 }, () => alphabet[randomInt(alphabet.length)]).join("");
  return [group(), group(), group(), group()].join("-");
}

export const usersPath = (state) => path.join(state, "users.json");
export const escrowPath = (state) => path.join(state, "escrow.json");

/** Opens the DEK with the passphrase of the administrator given by --admin. */
export async function openDekAsAdmin(args, state, master, users) {
  if (!args.admin) die("--admin <userId> is required");
  const u = users[args.admin];
  if (!u) die(`user "${args.admin}" not found in ${usersPath(state)}`);
  const pass = await askSecret(`Passphrase of ${args.admin}: `, "ENCDEC_ADMIN_PASSPHRASE");
  try {
    const pepper = api.deriveUserPepper(master, args.admin);
    return { dek: api.openUserSlot(pass, pepper, args.admin, u.privateSlot, u.wrappedDek), pass };
  } catch {
    die("wrong passphrase, wrong master secret, or altered slot");
  }
}

/** Recovers the DEK from escrow shares (files with one `sss1|...` share each). */
export function dekFromShares(escrow, shareFiles) {
  const shares = shareFiles.map((f) => fs.readFileSync(f.trim(), "utf8").trim());
  try {
    const sk = api.combineShares(shares);
    return api.openEscrowWrap(sk, escrow.id, escrow.wrappedDek);
  } catch {
    die("the shares do not recover the DEK (too few shares, wrong shares, or escrow.json out of date)");
  }
}
