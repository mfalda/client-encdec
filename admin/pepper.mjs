// Prints the per-user pepper (hex) = HMAC-SHA256(master secret, userId), the value that the
// server delivers to the browser after authenticating the user. The master secret itself must
// never leave the server. Use this script to check an implementation of the same formula in
// another language (see "Test vector" in README.md).
//
// Usage: node admin/pepper.mjs <userId> [--state dir] [--master file]

import { api, parseArgs, die, stateDir, readMaster } from "./lib.mjs";

const args = parseArgs(process.argv.slice(2));
const userId = args._[0];
if (!userId) die("usage: node admin/pepper.mjs <userId> [--state dir] [--master file]");
console.log(api.deriveUserPepper(readMaster(args, stateDir(args)), userId));
