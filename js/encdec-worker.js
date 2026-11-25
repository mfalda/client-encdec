// Dedicated Web Worker for client-encdec v3:
// 1. Keeps the unlocked DEK strictly inside Worker closure memory (never in sessionStorage).
// 2. Runs Argon2id (64 MiB, 10 iters, 4 lanes) and batch decryption off the browser main thread,
//    preventing UI freezes on clinical workstations and tablets.

import init, {
  openUserSlot,
  openSlot,
  encryptText,
  decryptText,
  searchTag,
  searchToken,
  normalizeSearch,
  encryptIndexBlob,
  decryptIndexBlob,
} from "../pkg/client_encdec.js";

let initialized = false;
let sessionDek = null; // Held only in Worker heap memory; cleared on lock() or worker termination.

async function ensureInit() {
  if (!initialized) {
    await init();
    initialized = true;
  }
}

function requireDek() {
  if (!sessionDek) throw new Error("Session locked: call unlockUserSlot first");
  return sessionDek;
}

self.onmessage = async (event) => {
  const { id, op, payload } = event.data;
  try {
    await ensureInit();
    let result;
    switch (op) {
      case "unlockUserSlot": {
        const { password, userPepper, userId, privateSlot, wrappedDek } = payload;
        sessionDek = openUserSlot(password, userPepper, userId, privateSlot, wrappedDek);
        result = { unlocked: true };
        break;
      }
      case "unlockLegacySlot": {
        const { password, secret, userId, slot } = payload;
        sessionDek = openSlot(password, secret, userId, slot);
        result = { unlocked: true };
        break;
      }
      case "lock": {
        sessionDek = null;
        result = { unlocked: false };
        break;
      }
      case "encryptField": {
        const { text, prefLen = 0, field, recordId = "", padBlock } = payload;
        result = encryptText(requireDek(), text, prefLen, field, recordId, padBlock);
        break;
      }
      case "decryptField": {
        const { ct, field, recordId = "" } = payload;
        result = decryptText(requireDek(), ct, field, recordId);
        break;
      }
      case "decryptBatch": {
        // Decrypts an array of { ct, field, recordId } off the main thread (e.g. bucket results)
        const dek = requireDek();
        result = payload.items.map(({ ct, field, recordId = "" }) =>
          decryptText(dek, ct, field, recordId)
        );
        break;
      }
      case "searchTag": {
        const { term, prefLen = 3, field, bits = 6 } = payload;
        result = searchTag(requireDek(), term, prefLen, field, bits);
        break;
      }
      case "searchToken": {
        const { prefix, prefLen = 3, field, maxChars = 0 } = payload;
        result = searchToken(requireDek(), prefix, prefLen, field, maxChars);
        break;
      }
      case "normalizeSearch": {
        result = normalizeSearch(payload.text);
        break;
      }
      case "encryptIndexBlob": {
        result = encryptIndexBlob(requireDek(), payload.plaintext, payload.indexName);
        break;
      }
      case "decryptIndexBlob": {
        result = decryptIndexBlob(requireDek(), payload.blob, payload.indexName);
        break;
      }
      default:
        throw new Error(`Unsupported worker op: ${op}`);
    }
    self.postMessage({ id, ok: true, result });
  } catch (err) {
    self.postMessage({ id, ok: false, error: err?.message ?? String(err) });
  }
};
