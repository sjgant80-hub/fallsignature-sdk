// verify.js · Ed25519 verification · verbatim from source verifyBytes + btn-verify flow

import { b64dec, enc, sha256hex } from './util.js';
import { extractQuineStamp, buildQuineStamp } from './quine.js';
import { QUINE_PLACEHOLDER } from './index.js';

export async function verifyBytes(bytes, sigB64, pubB64) {
  const pubRaw = b64dec(pubB64);
  const pub = await crypto.subtle.importKey('raw', pubRaw, { name: 'Ed25519' }, true, ['verify']);
  const sig = b64dec(sigB64);
  return await crypto.subtle.verify({ name: 'Ed25519' }, pub, sig, bytes);
}

/**
 * Verify a signed bundle.
 * @param {object} bundle
 * @returns {Promise<{valid: boolean, signer: string, fingerprint: string, timestamp: string, encoding: string, filename?: string}>}
 */
export async function verifyBundle(bundle) {
  if (bundle.algorithm !== 'Ed25519') throw new Error('algorithm not Ed25519');
  if (!bundle.signature || !bundle.pubkey || bundle.content === undefined) {
    throw new Error('bundle missing required fields');
  }
  const bytes = bundle.encoding === 'base64' ? b64dec(bundle.content) : enc.encode(bundle.content);
  const valid = await verifyBytes(bytes, bundle.signature, bundle.pubkey);
  const fp = (await sha256hex(b64dec(bundle.pubkey))).slice(0, 16);
  return {
    valid,
    signer: bundle.pubkey,
    fingerprint: fp,
    timestamp: bundle.timestamp,
    encoding: bundle.encoding || 'utf8',
    filename: bundle.filename,
    mode: 'bundle'
  };
}

/**
 * Verify a quine-stamped text.
 * @param {string} text
 */
export async function verifyQuine(text) {
  const stamp = extractQuineStamp(text);
  if (!stamp) throw new Error('quine stamp malformed');
  const before = text.slice(0, stamp.start);
  const stampWithPlaceholder = buildQuineStamp(stamp.pubkey, stamp.timestamp, QUINE_PLACEHOLDER);
  const signedText = before + stampWithPlaceholder;
  const valid = await verifyBytes(enc.encode(signedText), stamp.signature, stamp.pubkey);
  const fp = (await sha256hex(b64dec(stamp.pubkey))).slice(0, 16);
  return {
    valid,
    signer: stamp.pubkey,
    fingerprint: fp,
    timestamp: stamp.timestamp,
    mode: 'quine',
    content_preview: before.slice(0, 300) + (before.length > 300 ? '…' : '')
  };
}

/**
 * Auto-detect bundle-vs-quine and verify.
 * @param {string|object} input
 */
export async function verify(input) {
  if (typeof input === 'object' && input !== null) return await verifyBundle(input);
  const s = String(input).trim();
  if (s.includes('—— FALLSIGNATURE ——')) return await verifyQuine(s);
  return await verifyBundle(JSON.parse(s));
}
