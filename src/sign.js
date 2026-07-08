// sign.js · Ed25519 signing primitives · verbatim from source signBytes + btn-sign flow

import { b64enc, enc, nowIso } from './util.js';
import { ISSUER, ALGORITHM } from './index.js';

export async function signBytes(bytes, privateKey) {
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, bytes);
  return b64enc(sig);
}

export async function signText(text, keypair) {
  return await signBytes(enc.encode(text), keypair.privateKey);
}

// Sign raw file bytes (Uint8Array or ArrayBuffer).
export async function signFile(bytes, keypair, filename) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return await signBundle(buf, keypair, { filename, encoding: 'base64' });
}

/**
 * Produce a full signed bundle · matches the source JSON schema.
 * @param {string|Uint8Array} content
 * @param {object} keypair - result of generateKeypair()
 * @param {object} [opts] - { encoding, filename }
 * @returns {Promise<object>} the signed bundle
 */
export async function signBundle(content, keypair, opts = {}) {
  const timestamp = opts.timestamp || nowIso();
  let bytes, contentField, encoding;

  if (typeof content === 'string') {
    encoding = opts.encoding || 'utf8';
    if (encoding === 'base64') {
      contentField = content;
      const { b64dec } = await import('./util.js');
      bytes = b64dec(content);
    } else {
      contentField = content;
      bytes = enc.encode(content);
    }
  } else {
    bytes = content instanceof Uint8Array ? content : new Uint8Array(content);
    encoding = opts.encoding || 'base64';
    contentField = b64enc(bytes);
  }

  const signature = await signBytes(bytes, keypair.privateKey);
  const bundle = {
    algorithm: ALGORITHM,
    content: contentField,
    encoding,
    signature,
    pubkey: keypair.pubB64,
    timestamp,
    issuer: ISSUER
  };
  if (opts.filename) bundle.filename = opts.filename;
  return bundle;
}
