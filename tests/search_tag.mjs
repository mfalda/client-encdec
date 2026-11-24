// Run: node tests/search_tag.mjs  (JS twin against the reference vectors computed in Python)
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { searchTagJS } from "../js/aes-gcm-siv.js";
const cases = JSON.parse(readFileSync(new URL("./tag_vectors.json", import.meta.url), "utf8"));
for (const [key, term, pl, field, bits, expected] of cases)
  assert.equal(await searchTagJS(key, term, pl, field, bits), expected, `${term} ${field} ${bits}`);
console.log(`search_tag.mjs: ${cases.length} vectors OK`);
