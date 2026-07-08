// keypair.js · Ed25519 keypair generation, IDB persistence, encrypted export/import
// Extracted verbatim from fallsignature/index.html (generateKeypair, loadKeypair, wipeKeys)
// with additions for passphrase-encrypted export via AES-GCM.

import { b64enc, b64dec, sha256hex, nowIso, enc, dec } from './util.js';

const DB_NAME = 'fallsignature', DB_VERSION = 1;

function openDB() {
  return new Promise((res, rej) => {
    if (typeof indexedDB === 'undefined') { rej(new Error('IndexedDB not available (Node)')); return; }
    const r = indexedDB.open(DB_NAME, DB_VERSION);
    r.onupgradeneeded = () => {
      const d = r.result;
      if (!d.objectStoreNames.contains('keys')) d.createObjectStore('keys');
      if (!d.objectStoreNames.contains('meta')) d.createObjectStore('meta');
    };
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}

async function idbPut(store, key, val) {
  const d = await openDB();
  return new Promise((res, rej) => {
    const t = d.transaction(store, 'readwrite');
    t.objectStore(store).put(val, key);
    t.oncomplete = () => res();
    t.onerror = () => rej(t.error);
  });
}
async function idbGet(store, key) {
  const d = await openDB();
  return new Promise((res, rej) => {
    const t = d.transaction(store, 'readonly');
    const r = t.objectStore(store).get(key);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idbDel(store, key) {
  const d = await openDB();
  return new Promise((res, rej) => {
    const t = d.transaction(store, 'readwrite');
    t.objectStore(store).delete(key);
    t.oncomplete = () => res();
    t.onerror = () => rej(t.error);
  });
}

export async function fingerprint(rawPub) {
  return (await sha256hex(new Uint8Array(rawPub))).slice(0, 16);
}

export async function publicKeyFromRaw(rawPub) {
  return await crypto.subtle.importKey('raw', rawPub, { name: 'Ed25519' }, true, ['verify']);
}

export async function generateKeypair() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const jwkPub = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const jwkPriv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const rawPub = await crypto.subtle.exportKey('raw', kp.publicKey);
  const pubB64 = b64enc(rawPub);
  const fp = await fingerprint(rawPub);
  const createdAt = nowIso();
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    pubB64,
    jwkPub,
    jwkPriv,
    createdAt,
    fingerprint: fp
  };
}

export async function saveKeypairToIDB(kp) {
  await idbPut('keys', 'jwkPub', kp.jwkPub);
  await idbPut('keys', 'jwkPriv', kp.jwkPriv);
  await idbPut('meta', 'createdAt', kp.createdAt);
}

export async function loadKeypairFromIDB() {
  const jwkPub = await idbGet('keys', 'jwkPub');
  const jwkPriv = await idbGet('keys', 'jwkPriv');
  const createdAt = await idbGet('meta', 'createdAt');
  if (!jwkPub || !jwkPriv) return null;
  const publicKey = await crypto.subtle.importKey('jwk', jwkPub, { name: 'Ed25519' }, true, ['verify']);
  const privateKey = await crypto.subtle.importKey('jwk', jwkPriv, { name: 'Ed25519' }, true, ['sign']);
  const rawPub = await crypto.subtle.exportKey('raw', publicKey);
  const pubB64 = b64enc(rawPub);
  const fp = await fingerprint(rawPub);
  return {
    privateKey, publicKey, pubB64, jwkPub, jwkPriv,
    createdAt: createdAt || 'unknown', fingerprint: fp
  };
}

export async function wipeKeypairFromIDB() {
  await idbDel('keys', 'jwkPub');
  await idbDel('keys', 'jwkPriv');
  await idbDel('meta', 'createdAt');
}

// Plain JSON export (unencrypted) — verbatim from source btn-export-key.
export function exportKeypair(kp) {
  return {
    format: 'fallsignature-keypair-v1',
    algorithm: 'Ed25519',
    createdAt: kp.createdAt,
    fingerprint: kp.fingerprint,
    pubB64: kp.pubB64,
    jwkPublic: kp.jwkPub,
    jwkPrivate: kp.jwkPriv,
    exportedAt: nowIso()
  };
}

export async function importKeypair(data) {
  if (!data.jwkPublic || !data.jwkPrivate) throw new Error('missing jwk fields');
  const publicKey = await crypto.subtle.importKey('jwk', data.jwkPublic, { name: 'Ed25519' }, true, ['verify']);
  const privateKey = await crypto.subtle.importKey('jwk', data.jwkPrivate, { name: 'Ed25519' }, true, ['sign']);
  const rawPub = await crypto.subtle.exportKey('raw', publicKey);
  const pubB64 = b64enc(rawPub);
  const fp = await fingerprint(rawPub);
  return {
    privateKey, publicKey, pubB64,
    jwkPub: data.jwkPublic, jwkPriv: data.jwkPrivate,
    createdAt: data.createdAt || nowIso(),
    fingerprint: fp
  };
}

// AES-GCM passphrase encryption for portable off-device keypair backups.
async function deriveAesKey(passphrase, salt) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(passphrase),
    { name: 'PBKDF2' }, false, ['deriveKey']
  );
  return await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false, ['encrypt', 'decrypt']
  );
}

export async function encryptKeypair(kp, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await deriveAesKey(passphrase, salt);
  const payload = JSON.stringify(exportKeypair(kp));
  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, aesKey, enc.encode(payload)
  );
  return {
    format: 'fallsignature-keypair-encrypted-v1',
    kdf: 'PBKDF2-SHA256',
    iterations: 250000,
    cipher: 'AES-GCM-256',
    salt: b64enc(salt),
    iv: b64enc(iv),
    ciphertext: b64enc(cipher),
    fingerprint: kp.fingerprint,
    exportedAt: nowIso()
  };
}

export async function decryptKeypair(encrypted, passphrase) {
  if (encrypted.format !== 'fallsignature-keypair-encrypted-v1') {
    throw new Error('unsupported encrypted format');
  }
  const salt = b64dec(encrypted.salt);
  const iv = b64dec(encrypted.iv);
  const ciphertext = b64dec(encrypted.ciphertext);
  const aesKey = await deriveAesKey(passphrase, salt);
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ciphertext);
  } catch {
    throw new Error('wrong passphrase or corrupt payload');
  }
  const data = JSON.parse(dec.decode(plain));
  return await importKeypair(data);
}
