// TypeScript definitions for @ai-native-solutions/fallsignature-sdk

export const VERSION: string;
export const ISSUER: string;
export const ALGORITHM: 'Ed25519';
export const QUINE_PLACEHOLDER: string;

export interface Keypair {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  pubB64: string;
  jwkPub: JsonWebKey;
  jwkPriv: JsonWebKey;
  createdAt: string;
  fingerprint: string;
}

export interface SignedBundle {
  algorithm: 'Ed25519';
  content: string;
  encoding: 'utf8' | 'base64';
  signature: string;
  pubkey: string;
  timestamp: string;
  issuer: string;
  filename?: string;
}

export interface VerifyResult {
  valid: boolean;
  signer: string;
  fingerprint: string;
  timestamp: string;
  encoding?: string;
  filename?: string;
  mode: 'bundle' | 'quine';
  content_preview?: string;
}

export interface EncryptedKeypair {
  format: 'fallsignature-keypair-encrypted-v1';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  cipher: 'AES-GCM-256';
  salt: string;
  iv: string;
  ciphertext: string;
  fingerprint: string;
  exportedAt: string;
}

export interface ExportedKeypair {
  format: 'fallsignature-keypair-v1';
  algorithm: 'Ed25519';
  createdAt: string;
  fingerprint: string;
  pubB64: string;
  jwkPublic: JsonWebKey;
  jwkPrivate: JsonWebKey;
  exportedAt: string;
}

// util
export function b64enc(buf: ArrayBuffer | Uint8Array): string;
export function b64dec(s: string): Uint8Array;
export function sha256hex(bytes: Uint8Array | ArrayBuffer): Promise<string>;
export function nowIso(): string;
export function isEd25519Supported(): Promise<boolean>;

// keypair
export function generateKeypair(): Promise<Keypair>;
export function fingerprint(rawPub: ArrayBuffer | Uint8Array): Promise<string>;
export function publicKeyFromRaw(rawPub: ArrayBuffer | Uint8Array): Promise<CryptoKey>;
export function exportKeypair(kp: Keypair): ExportedKeypair;
export function importKeypair(data: ExportedKeypair): Promise<Keypair>;
export function encryptKeypair(kp: Keypair, passphrase: string): Promise<EncryptedKeypair>;
export function decryptKeypair(encrypted: EncryptedKeypair, passphrase: string): Promise<Keypair>;
export function saveKeypairToIDB(kp: Keypair): Promise<void>;
export function loadKeypairFromIDB(): Promise<Keypair | null>;
export function wipeKeypairFromIDB(): Promise<void>;

// sign
export function signBytes(bytes: Uint8Array, privateKey: CryptoKey): Promise<string>;
export function signText(text: string, keypair: Keypair): Promise<string>;
export function signFile(bytes: Uint8Array, keypair: Keypair, filename?: string): Promise<SignedBundle>;
export function signBundle(
  content: string | Uint8Array,
  keypair: Keypair,
  opts?: { encoding?: 'utf8' | 'base64'; filename?: string; timestamp?: string }
): Promise<SignedBundle>;

// verify
export function verifyBytes(bytes: Uint8Array, sigB64: string, pubB64: string): Promise<boolean>;
export function verifyBundle(bundle: SignedBundle): Promise<VerifyResult>;
export function verifyQuine(text: string): Promise<VerifyResult>;
export function verify(input: string | SignedBundle): Promise<VerifyResult>;

// quine
export function buildQuineStamp(pubB64: string, timestamp: string, signature: string): string;
export function extractQuineStamp(text: string): { pubkey: string; timestamp: string; signature: string; full: string; start: number } | null;
export function signQuine(text: string, keypair: Keypair, timestamp?: string): Promise<string>;
export function stampText(text: string, keypair: Keypair, timestamp?: string): Promise<string>;
