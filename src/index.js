// @ai-native-solutions/fallsignature-sdk
// Sovereign Ed25519 signing SDK · extracted verbatim from fallsignature/index.html.
// Browser: uses Web Crypto for keys + sign/verify, IndexedDB for persistence.
// Node 18+: use --experimental-webcrypto flags or Node 20+ where subtle.Ed25519 is native.

export const VERSION = '1.0.0';
export const ISSUER = 'FallSignature';
export const ALGORITHM = 'Ed25519';
export const QUINE_PLACEHOLDER = '%SIGNATURE_PLACEHOLDER%';

export {
  b64enc, b64dec, sha256hex, nowIso, isEd25519Supported
} from './util.js';
export {
  generateKeypair, exportKeypair, importKeypair,
  loadKeypairFromIDB, saveKeypairToIDB, wipeKeypairFromIDB,
  publicKeyFromRaw, fingerprint,
  encryptKeypair, decryptKeypair
} from './keypair.js';
export {
  signBytes, signText, signFile, signBundle
} from './sign.js';
export {
  verifyBytes, verifyBundle, verifyQuine, verify
} from './verify.js';
export {
  buildQuineStamp, extractQuineStamp, stampText, signQuine
} from './quine.js';
