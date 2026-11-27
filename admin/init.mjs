// First setup. Creates, in the state folder (default ./encdec-state):
//   master.secret          server master secret (mode 0400): keep it ONLY on the server
//   users.json             the first administrator: publicKey, privateSlot (uslot2), wrappedDek (wrap2)
//   escrow.json            public part of the recovery escrow: id, publicKey, wrappedDek (wrap2)
//   escrow-shares/         t-of-n Shamir shares of the escrow private key (one file per custodian)
// The DEK is generated in memory and is never written to disk in clear.
//
// Usage: node admin/init.mjs --admin <userId> [--state dir] [--threshold 2] [--shares 3]
// The passphrase is asked on the terminal (or taken from ENCDEC_ADMIN_PASSPHRASE).

import path from "node:path";
import fs from "node:fs";
import {
  api, parseArgs, die, stateDir, writeJson, writeNewSecretFile, askSecret, checkPassphrase,
  usersPath, escrowPath, LIB_VERSION,
} from "./lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.admin) die("usage: node admin/init.mjs --admin <userId> [--state dir] [--threshold 2] [--shares 3]");
const state = stateDir(args);
const t = Number(args.threshold ?? 2);
const n = Number(args.shares ?? 3);
if (!(Number.isInteger(t) && Number.isInteger(n) && t >= 2 && n >= t && n <= 255)) die("need 2 <= threshold <= shares <= 255");
if (fs.existsSync(usersPath(state)) || fs.existsSync(path.join(state, "master.secret"))) {
  die(`${state} is already initialised: use admin/add-user.mjs, or admin/rotate-dek.mjs for a full reset`);
}

const pass = await askSecret(`Passphrase for ${args.admin}: `, "ENCDEC_ADMIN_PASSPHRASE");
checkPassphrase(pass, args.admin);
if (!process.env.ENCDEC_ADMIN_PASSPHRASE) {
  const again = await askSecret("Repeat the passphrase: ", "ENCDEC_ADMIN_PASSPHRASE");
  if (again !== pass) die("the two passphrases differ");
}

const master = api.generateSecret();
const dek = api.generateDek();

const pepper = api.deriveUserPepper(master, args.admin);
const { publicKey, privateSlot } = JSON.parse(api.createUserIdentity(pass, pepper, args.admin));
const wrappedDek = api.wrapDekForUser(dek, publicKey, args.admin);
if (api.openUserSlot(pass, pepper, args.admin, privateSlot, wrappedDek) !== dek) die("self-check failed for the administrator slot");

const escrowId = "escrow";
const kp = JSON.parse(api.generateEscrowKeypair());
const escrowWrap = api.wrapDekForUser(dek, kp.publicKey, escrowId);
const shares = api.splitSecret(kp.secretKey, t, n);
const sample = shares.slice(shares.length - t); // the last t shares
if (api.openEscrowWrap(api.combineShares(sample), escrowId, escrowWrap) !== dek) die("self-check failed for the escrow recovery");

writeNewSecretFile(path.join(state, "master.secret"), master);
writeJson(usersPath(state), { [args.admin]: { publicKey, privateSlot, wrappedDek } });
writeJson(escrowPath(state), { id: escrowId, publicKey: kp.publicKey, wrappedDek: escrowWrap, threshold: t, shares: n, libVersion: LIB_VERSION });
shares.forEach((s, i) => writeNewSecretFile(path.join(state, "escrow-shares", `share-${i + 1}.txt`), s));

console.log(`Initialised in ${state}`);
console.log(`  administrator: ${args.admin}`);
console.log(`  escrow: ${t}-of-${n} shares in ${path.join(state, "escrow-shares")}`);
console.log("Next steps:");
console.log("  1. Give each share file to a DIFFERENT custodian, then delete the files from this server.");
console.log("  2. Back up master.secret separately from the database backups (without it nothing opens).");
console.log("  3. Import users.json (and escrow.json) into your database (node admin/export-sql.mjs prints the SQL); never import master.secret.");
