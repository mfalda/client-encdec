// Adds a user: creates their X25519 identity and wraps the current DEK for them (wrap2).
// The administrator needs only their own passphrase; nobody else's.
// The new user gets a one-time passphrase (generated, or taken from ENCDEC_NEW_PASSPHRASE):
// give it to them through a different channel and have them change it at the first login.
//
// Usage: node admin/add-user.mjs --admin <adminId> --user <newUserId> [--state dir] [--master file]

import {
  api, parseArgs, die, stateDir, readJson, writeJson, readMaster, openDekAsAdmin,
  checkPassphrase, generatePassphrase, usersPath,
} from "./lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.admin || !args.user) die("usage: node admin/add-user.mjs --admin <adminId> --user <newUserId> [--state dir]");
const state = stateDir(args);
const master = readMaster(args, state);
const users = readJson(usersPath(state));
if (users[args.user]) die(`user "${args.user}" already exists`);

const { dek } = await openDekAsAdmin(args, state, master, users);

const temp = process.env.ENCDEC_NEW_PASSPHRASE ?? generatePassphrase();
checkPassphrase(temp, args.user);
const pepper = api.deriveUserPepper(master, args.user);
const { publicKey, privateSlot } = JSON.parse(api.createUserIdentity(temp, pepper, args.user));
const wrappedDek = api.wrapDekForUser(dek, publicKey, args.user);
if (api.openUserSlot(temp, pepper, args.user, privateSlot, wrappedDek) !== dek) die("self-check failed for the new user");

users[args.user] = { publicKey, privateSlot, wrappedDek };
writeJson(usersPath(state), users);

console.log(`User "${args.user}" added to ${usersPath(state)}; import the new entry into your database.`);
if (!process.env.ENCDEC_NEW_PASSPHRASE) console.log(`One-time passphrase (shown once): ${temp}`);
