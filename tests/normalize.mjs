// Run: node tests/normalize.mjs   (checks the JS twin against the same hand-written cases as Rust)
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { normalizeSearchJS } from "../js/aes-gcm-siv.js";

const cases = JSON.parse(readFileSync(new URL("./normalize_cases.json", import.meta.url), "utf8"));
assert.ok(cases.length >= 10);
for (const [input, expected] of cases) {
  assert.equal(normalizeSearchJS(input), expected, `input ${JSON.stringify(input)}`);
  assert.equal(normalizeSearchJS(expected), expected, `idempotence ${JSON.stringify(input)}`);
}
console.log(`normalize.mjs: ${cases.length} cases OK`);
