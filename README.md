# @ai-native-solutions/fallsignature-sdk

Sovereign SDK for **FallSignature** — a private content-signing tool. Runs on your device. Private key never leaves it.

The SDK exposes the same Ed25519 keypair generation, sign/verify primitives, quine-mode self-referencing stamp, IndexedDB persistence, and AES-GCM passphrase export that power the FallSignature browser app. Use it to embed sovereign content signing in any web app, Node.js service, or Electron app.

> **No accounts, no servers, no trust anchors.** Just math.

## Install

```bash
npm install @ai-native-solutions/fallsignature-sdk
```

Node **20+** for native `crypto.subtle` Ed25519. Chrome 113+, Edge 113+, Safari 17+, Firefox 130+ in the browser.

## Quick start

```js
import {
  generateKeypair, signBundle, verify, signQuine, verifyQuine
} from '@ai-native-solutions/fallsignature-sdk';

const kp = await generateKeypair();
console.log(kp.pubB64, kp.fingerprint);

// Bundle mode — signature detached in a JSON envelope
const bundle = await signBundle('the mountain speaks slowly', kp);
const check  = await verify(bundle);        // { valid: true, signer, fingerprint, ... }

// Quine mode — signature embedded at the end of the file, self-verifying
const stamped = await signQuine('every artefact carries its own witness', kp);
const check2  = await verifyQuine(stamped); // { valid: true, ... }
```

## Full API surface

### Keypair (`/keypair`)

- `generateKeypair()` → `{ privateKey, publicKey, pubB64, jwkPub, jwkPriv, createdAt, fingerprint }`
- `fingerprint(rawPub)` — SHA-256 hex of raw public key, first 16 chars
- `publicKeyFromRaw(rawPub)` — import a raw Ed25519 public key
- `exportKeypair(kp)` / `importKeypair(data)` — plain JWK JSON export
- `encryptKeypair(kp, passphrase)` / `decryptKeypair(enc, passphrase)` — AES-GCM-256 · PBKDF2-SHA256 250k iterations
- `saveKeypairToIDB(kp)` / `loadKeypairFromIDB()` / `wipeKeypairFromIDB()` — browser IndexedDB persistence (`fallsignature` v1, stores: `keys`, `meta`)

### Sign (`/sign`)

- `signBytes(bytes, privateKey)` → base64 signature string
- `signText(text, keypair)` → base64 signature over UTF-8 bytes
- `signBundle(content, keypair, opts?)` → full signed bundle JSON
  - `content` may be a `string` (utf8) or `Uint8Array` (base64-encoded in bundle)
  - `opts.encoding` — force `'utf8'` or `'base64'`
  - `opts.filename` — attach an original-filename hint
- `signFile(bytes, keypair, filename?)` — convenience for raw file bytes

The bundle schema:

```json
{
  "algorithm": "Ed25519",
  "content":   "<utf8 string OR base64>",
  "encoding":  "utf8" | "base64",
  "signature": "<base64 Ed25519 signature>",
  "pubkey":    "<base64 raw public key>",
  "timestamp": "<ISO 8601>",
  "issuer":    "FallSignature",
  "filename":  "<optional>"
}
```

### Verify (`/verify`)

- `verifyBytes(bytes, sigB64, pubB64)` → `boolean`
- `verifyBundle(bundle)` → `{ valid, signer, fingerprint, timestamp, encoding, filename?, mode: 'bundle' }`
- `verifyQuine(text)` → `{ valid, signer, fingerprint, timestamp, mode: 'quine', content_preview }`
- `verify(input)` — auto-detects bundle vs quine (accepts object, JSON string, or quine-stamped text)

### Quine mode (`/quine`)

Self-referencing signature stamp appended to text. The stamp itself is part of what was signed — replace the signature with a `%SIGNATURE_PLACEHOLDER%`, sign, then substitute the real signature in. The whole file is self-verifying.

```
—— FALLSIGNATURE ——
algorithm: Ed25519
pubkey:    <base64>
timestamp: <ISO 8601>
signature: <base64>
—— END SIGNATURE ——
```

- `signQuine(text, keypair, timestamp?)` — returns the stamped text
- `buildQuineStamp(pubB64, timestamp, signature)` — assemble a stamp string
- `extractQuineStamp(text)` — pull `{ pubkey, timestamp, signature, full, start }` from a stamped text
- `stampText` — alias for `signQuine` (used by the MCP tool naming)

### Util (`/util`)

- `b64enc(buf)` / `b64dec(s)` — browser + Node safe base64
- `sha256hex(bytes)` — hex digest string
- `nowIso()` — timestamp helper
- `isEd25519Supported()` — feature-detect Web Crypto Ed25519

## Playground

An offline playground page is at [`docs/index.html`](docs/index.html) — live at [https://sjgant80-hub.github.io/fallsignature-sdk/](https://sjgant80-hub.github.io/fallsignature-sdk/). Sign and verify text right there. Nothing leaves the browser.

## Example

```bash
node examples/quick-start.mjs
```

Full end-to-end demo: keypair → bundle sign+verify → quine sign+verify → auto-detect verify → passphrase export/import.

## Design principles

- **Sovereign.** The private key stays local. IndexedDB by default, exportable to encrypted JSON off-device.
- **No dependencies.** Zero runtime deps. Everything ships on Web Crypto + the platform.
- **Verbatim extraction.** All primitives lifted directly from [`fallsignature/index.html`](https://github.com/sjgant80-hub/fallsignature) so the shell app and the SDK stay bit-identical.
- **MIT.** Fork it, ship it, mint it.

## License

MIT · © 2026 AI-Native Solutions
