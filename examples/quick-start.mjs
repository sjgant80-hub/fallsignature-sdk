// examples/quick-start.mjs — 30-line demo of the fallsignature SDK
// Run: node examples/quick-start.mjs   (Node 20+ for native Ed25519)

import {
  generateKeypair, signText, signBundle, signQuine,
  verify, verifyQuine, verifyBundle,
  encryptKeypair, decryptKeypair
} from '../src/index.js';

// 1. Fresh keypair
const kp = await generateKeypair();
console.log('pubkey (b64):', kp.pubB64);
console.log('fingerprint :', kp.fingerprint);

// 2. Bundle sign + verify
const bundle = await signBundle('the mountain speaks in slow syllables', kp);
console.log('\nbundle:', JSON.stringify(bundle, null, 2).slice(0, 200), '...');
console.log('verified:', await verifyBundle(bundle));

// 3. Quine stamp + verify
const stamped = await signQuine('every artefact carries its own witness', kp);
console.log('\nquine head:', stamped.slice(0, 40), '...');
console.log('quine tail:', stamped.slice(-100));
console.log('verified  :', await verifyQuine(stamped));

// 4. Auto-detect verify
console.log('\nauto verify bundle:', (await verify(bundle)).valid);
console.log('auto verify quine :', (await verify(stamped)).valid);

// 5. Passphrase-encrypted export/import
const enc = await encryptKeypair(kp, 'correct horse battery staple');
console.log('\nencrypted export cipher:', enc.cipher, '· salt bytes:', enc.salt.length);
const restored = await decryptKeypair(enc, 'correct horse battery staple');
console.log('restored fingerprint match:', restored.fingerprint === kp.fingerprint);
