// quine.js · self-referencing signature stamps · verbatim from source

import { enc, nowIso } from './util.js';
import { signBytes } from './sign.js';
import { QUINE_PLACEHOLDER } from './index.js';

export function buildQuineStamp(pubB64, timestamp, signature) {
  return `\n\n—— FALLSIGNATURE ——\nalgorithm: Ed25519\npubkey: ${pubB64}\ntimestamp: ${timestamp}\nsignature: ${signature}\n—— END SIGNATURE ——\n`;
}

export function extractQuineStamp(text) {
  const re = /—— FALLSIGNATURE ——\nalgorithm: Ed25519\npubkey: ([^\n]+)\ntimestamp: ([^\n]+)\nsignature: ([^\n]+)\n—— END SIGNATURE ——\n?/;
  const m = text.match(re);
  if (!m) return null;
  const [full, pubkey, timestamp, signature] = m;
  const start = text.indexOf(full);
  return { pubkey, timestamp, signature, full, start };
}

/**
 * Sign a text with the quine pattern — appends a signature stamp to the text
 * such that the entire stamped file self-verifies.
 * @param {string} text
 * @param {object} keypair - { privateKey, pubB64 }
 * @param {string} [timestamp]
 * @returns {Promise<string>} the stamped text
 */
export async function signQuine(text, keypair, timestamp) {
  const ts = timestamp || nowIso();
  const stampWithPlaceholder = buildQuineStamp(keypair.pubB64, ts, QUINE_PLACEHOLDER);
  const contentWithPlaceholder = text + stampWithPlaceholder;
  const bytes = enc.encode(contentWithPlaceholder);
  const sig = await signBytes(bytes, keypair.privateKey);
  return contentWithPlaceholder.replace(QUINE_PLACEHOLDER, sig);
}

/** Alias · matches MCP tool naming. */
export const stampText = signQuine;
