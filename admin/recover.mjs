// Recovery from the escrow: when no administrator can unlock (passphrases lost), t custodians
// bring their shares; the DEK is recovered in memory and a user (new or existing) gets a fresh
// identity and a new wrap2, with a one-time passphrase.
// It does NOT change the DEK. If the DEK may have been exposed, run admin/rotate-dek.mjs afterwards.
//
// Usage: node admin/recover.mjs --shares share-1.txt,share-3.txt --user <userId> [--state dir] [--master file]

import fs from "node:fs";
import { api, parseArgs, die, stateDir, readJson, writeJson, readMaster, dekFromShares, generatePassphrase, usersPath, escrowPath } from "./lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.shares || !args.user) die("usage: node admin/recover.mjs --shares f1,f2 --user <userId> [--state dir]");
const state = stateDir(args);
const master = readMaster(args, state);
const escrow = readJson(escrowPath(state));
const users = fs.existsSync(usersPath(state)) ? readJson(usersPath(state)) : {};

const dek = dekFromShares(escrow, args.shares.split(","));
const temp = process.env.ENCDEC_NEW_PASSPHRASE ?? generatePassphrase();
const pepper = api.deriveUserPepper(master, args.user);
const { publicKey, privateSlot } = JSON.parse(api.createUserIdentity(temp, pepper, args.user));
const wrappedDek = api.wrapDekForUser(dek, publicKey, args.user);
if (api.openUserSlot(temp, pepper, args.user, privateSlot, wrappedDek) !== dek) die("self-check failed");

const replaced = Boolean(users[args.user]);
users[args.user] = { publicKey, privateSlot, wrappedDek };
writeJson(usersPath(state), users);
console.log(`DEK recovered; ${replaced ? "replaced" : "created"} the entry of "${args.user}" in ${usersPath(state)} (previous file saved as .bak-*).`);
if (!process.env.ENCDEC_NEW_PASSPHRASE) console.log(`One-time passphrase (shown once): ${temp}`);
console.log("Import the entry into your database. If the DEK may have been exposed, run admin/rotate-dek.mjs now.");
