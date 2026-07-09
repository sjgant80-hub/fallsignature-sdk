// fallsignature SDK · sovereign single-file library · MIT · AI-Native Solutions
// Extracted from fallsignature/index.html · 21326 bytes of source logic
// Public-safe: no primes/glyphs/dyad references

// ---------- utilities ----------
const b64enc = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
};
const b64dec = (s) => {
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
};
const enc = new TextEncoder();
const dec = new TextDecoder();
const nowIso = () => new Date().toISOString();
const escapeHtml = (s) => String(s || '').replace(/[<>&"']/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&#39;'})[c]);
async function sha256hex(bytes) {
  const h = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(h)).map(b => b.toString(16).padStart(2, '0')).join('');
}
// ---------- browser support ----------
let ED25519_SUPPORTED = false;
async function checkEd25519() {
  try {
    const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    if (kp && kp.privateKey && kp.publicKey) {
      ED25519_SUPPORTED = true;
      return true;
    }
  } catch (e) { /* fall through */ }
  ED25519_SUPPORTED = false;
  return false;
}
// ---------- IDB ----------
const DB_NAME = 'fallsignature', DB_VERSION = 1;
function openDB() {
  return new Promise((res, rej) => {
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
// ---------- key management ----------
let currentKeys = null; // { privateKey, publicKey, pubB64, jwkPub, jwkPriv, createdAt, fingerprint }
async function generateKeypair() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const jwkPub = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const jwkPriv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const rawPub = await crypto.subtle.exportKey('raw', kp.publicKey);
  const pubB64 = b64enc(rawPub);
  const fp = (await sha256hex(new Uint8Array(rawPub))).slice(0, 16);
  const createdAt = nowIso();
  await idbPut('keys', 'jwkPub', jwkPub);
  await idbPut('keys', 'jwkPriv', jwkPriv);
  await idbPut('meta', 'createdAt', createdAt);
  currentKeys = { privateKey: kp.privateKey, publicKey: kp.publicKey, pubB64, jwkPub, jwkPriv, createdAt, fingerprint: fp };
  renderKeys();
  return currentKeys;
}
async function loadKeypair() {
  const jwkPub = await idbGet('keys', 'jwkPub');
  const jwkPriv = await idbGet('keys', 'jwkPriv');
  const createdAt = await idbGet('meta', 'createdAt');
  if (!jwkPub || !jwkPriv) return null;
  const publicKey = await crypto.subtle.importKey('jwk', jwkPub, { name: 'Ed25519' }, true, ['verify']);
  const privateKey = await crypto.subtle.importKey('jwk', jwkPriv, { name: 'Ed25519' }, true, ['sign']);
  const rawPub = await crypto.subtle.exportKey('raw', publicKey);
  const pubB64 = b64enc(rawPub);
  const fp = (await sha256hex(new Uint8Array(rawPub))).slice(0, 16);
  currentKeys = { privateKey, publicKey, pubB64, jwkPub, jwkPriv, createdAt: createdAt || 'unknown', fingerprint: fp };
  return currentKeys;
}
async function ensureKeys() {
  if (currentKeys) return currentKeys;
  const loaded = await loadKeypair();
  if (loaded) return loaded;
  return await generateKeypair();
}
async function wipeKeys() {
  await idbDel('keys', 'jwkPub');
  await idbDel('keys', 'jwkPriv');
  await idbDel('meta', 'createdAt');
  currentKeys = null;
  renderKeys();
}
function renderKeys() {
  if (!currentKeys) {
    pubEl.textContent = 'no key yet — generate one on the Keys tab, or sign to auto-generate';
    fpEl.textContent = '—';
    createdEl.textContent = '—';
    pill.textContent = 'key: none';
    pill.classList.remove('on');
    return;
  }
  pubEl.textContent = currentKeys.pubB64;
  fpEl.textContent = currentKeys.fingerprint;
  createdEl.textContent = currentKeys.createdAt;
  pill.textContent = 'key: ' + currentKeys.fingerprint.slice(0, 8);
  pill.classList.add('on');
}
// ---------- signing ----------
async function signBytes(bytes) {
  await ensureKeys();
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, currentKeys.privateKey, bytes);
  return b64enc(sig);
}
async function verifyBytes(bytes, sigB64, pubB64) {
  const pubRaw = b64dec(pubB64);
  const pub = await crypto.subtle.importKey('raw', pubRaw, { name: 'Ed25519' }, true, ['verify']);
  const sig = b64dec(sigB64);
  return await crypto.subtle.verify({ name: 'Ed25519' }, pub, sig, bytes);
}
// ---------- quine mode ----------
const QUINE_PLACEHOLDER = '%SIGNATURE_PLACEHOLDER%';
function buildQuineStamp(pubB64, timestamp, signature) {
  return `\n\n—— FALLSIGNATURE ——\nalgorithm: Ed25519\npubkey: ${pubB64}\ntimestamp: ${timestamp}\nsignature: ${signature}\n—— END SIGNATURE ——\n`;
}
function extractQuineStamp(text) {
  const re = /—— FALLSIGNATURE ——\nalgorithm: Ed25519\npubkey: ([^\n]+)\ntimestamp: ([^\n]+)\nsignature: ([^\n]+)\n—— END SIGNATURE ——\n?/;
  const m = text.match(re);
  if (!m) return null;
  const [full, pubkey, timestamp, signature] = m;
  const start = text.indexOf(full);
  return { pubkey, timestamp, signature, full, start };
}
// ---------- UI: sign flow ----------
let currentSignContent = { text: '', bytes: null, isFile: false, filename: '', encoding: 'utf8' };
  currentSignContent = { text: e.target.value, bytes: enc.encode(e.target.value), isFile: false, filename: '', encoding: 'utf8' };
});
function wireDrop(dropEl, fileEl, onFile) {
  dropEl.addEventListener('click', () => fileEl.click());
  fileEl.addEventListener('change', (e) => { if (e.target.files[0]) onFile(e.target.files[0]); });
  dropEl.addEventListener('dragover', (e) => { e.preventDefault(); dropEl.classList.add('drag'); });
  dropEl.addEventListener('dragleave', () => dropEl.classList.remove('drag'));
  dropEl.addEventListener('drop', (e) => {
    e.preventDefault(); dropEl.classList.remove('drag');
    if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
  });
}
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  // try to detect text
  let isText = true;
  for (let i = 0; i < Math.min(bytes.length, 4096); i++) {
    if (bytes[i] === 0) { isText = false; break; }
  }
  if (isText) {
    const text = dec.decode(bytes);
    currentSignContent = { text, bytes, isFile: true, filename: file.name, encoding: 'utf8' };
  } else {
    currentSignContent = { text: b64enc(bytes), bytes, isFile: true, filename: file.name, encoding: 'base64' };
  }
});
  currentSignContent = { text: '', bytes: null, isFile: false, filename: '', encoding: 'utf8' };
};
  noticeEl.innerHTML = '';
  if (!ED25519_SUPPORTED) {
    noticeEl.innerHTML = `<div class="notice err"><strong>Ed25519 not supported</strong> — your browser doesn't expose Ed25519 via Web Crypto. Chrome 113+, Edge 113+, Safari 17+, Firefox 130+ required.</div>`;
    return;
  }
  if (!inputText && !currentSignContent.bytes) {
    noticeEl.innerHTML = `<div class="notice err"><strong>Empty</strong> — paste text or drop a file first.</div>`;
    return;
  }
  // if the user typed after loading a file, prefer the typed value
  if (!currentSignContent.isFile || currentSignContent.text !== inputText) {
    currentSignContent = { text: inputText, bytes: enc.encode(inputText), isFile: false, filename: '', encoding: 'utf8' };
  }
  await ensureKeys();
  const timestamp = nowIso();
  if (quine) {
    // quine: content is the text + a stamp with placeholder; sign that; substitute real sig in
    if (currentSignContent.encoding !== 'utf8') {
      noticeEl.innerHTML = `<div class="notice err"><strong>Quine mode is text-only</strong> — binary files can't have a stamp appended safely. Use bundle mode.</div>`;
      return;
    }
    const stampWithPlaceholder = buildQuineStamp(currentKeys.pubB64, timestamp, QUINE_PLACEHOLDER);
    const contentWithPlaceholder = currentSignContent.text + stampWithPlaceholder;
    const bytes = enc.encode(contentWithPlaceholder);
    const sig = await signBytes(bytes);
    const finalContent = contentWithPlaceholder.replace(QUINE_PLACEHOLDER, sig);
    noticeEl.innerHTML = `<div class="notice ok"><strong>Signed &middot; quine mode</strong> — the signature is embedded at the end of the content. The stamp is part of what was signed, making the whole file self-verifying.</div>`;
  } else {
    const bundle = {
      algorithm: 'Ed25519',
      content: currentSignContent.encoding === 'base64' ? currentSignContent.text : inputText,
      encoding: currentSignContent.encoding,
      signature: await signBytes(currentSignContent.encoding === 'base64' ? b64dec(currentSignContent.text) : enc.encode(inputText)),
      pubkey: currentKeys.pubB64,
      timestamp,
      issuer: 'FallSignature'
    };
    if (currentSignContent.filename) bundle.filename = currentSignContent.filename;
    noticeEl.innerHTML = `<div class="notice ok"><strong>Signed</strong> — share the JSON bundle. Anyone can verify it with the embedded public key.</div>`;
  }
};
  try { await navigator.clipboard.writeText(text); alert('Copied.'); }
  catch (e) { alert('Copy failed — select the text manually.'); }
};
  const ext = mode === 'quine' ? '.signed.txt' : '.sig.json';
  const stem = currentSignContent.filename ? currentSignContent.filename.replace(/\.[^.]+$/, '') : ('fallsignature-' + new Date().toISOString().slice(0,10));
  const blob = new Blob([text], { type: mode === 'quine' ? 'text/plain' : 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = stem + ext; a.click();
  URL.revokeObjectURL(url);
};
};
// ---------- UI: verify flow ----------
  const text = await file.text();
});
};
  resultEl.innerHTML = '';
  if (!input) {
    resultEl.innerHTML = `<div class="notice err"><strong>Empty</strong> — paste a signed bundle or quine-stamped file.</div>`;
    return;
  }
  if (!ED25519_SUPPORTED) {
    resultEl.innerHTML = `<div class="notice err"><strong>Ed25519 not supported</strong> — your browser doesn't expose Ed25519. Chrome 113+, Edge 113+, Safari 17+, Firefox 130+ required.</div>`;
    return;
  }
  // detect quine vs bundle
  const isQuine = input.includes('—— FALLSIGNATURE ——');
  try {
    if (isQuine) {
      const stamp = extractQuineStamp(input);
      if (!stamp) throw new Error('quine stamp malformed');
      // reconstruct what was signed: content with placeholder in place of signature
      const before = input.slice(0, stamp.start);
      const stampWithPlaceholder = buildQuineStamp(stamp.pubkey, stamp.timestamp, QUINE_PLACEHOLDER);
      const signedText = before + stampWithPlaceholder;
      const ok = await verifyBytes(enc.encode(signedText), stamp.signature, stamp.pubkey);
      renderVerifyResult(resultEl, ok, {
        algorithm: 'Ed25519',
        pubkey: stamp.pubkey,
        timestamp: stamp.timestamp,
        mode: 'quine',
        content_preview: before.slice(0, 300) + (before.length > 300 ? '…' : '')
      });
    } else {
      const bundle = JSON.parse(input);
      if (bundle.algorithm !== 'Ed25519') throw new Error('algorithm not Ed25519');
      if (!bundle.signature || !bundle.pubkey || bundle.content === undefined) throw new Error('bundle missing required fields');
      const bytes = bundle.encoding === 'base64' ? b64dec(bundle.content) : enc.encode(bundle.content);
      const ok = await verifyBytes(bytes, bundle.signature, bundle.pubkey);
      renderVerifyResult(resultEl, ok, {
        algorithm: bundle.algorithm,
        pubkey: bundle.pubkey,
        timestamp: bundle.timestamp,
        mode: 'bundle',
        filename: bundle.filename,
        encoding: bundle.encoding || 'utf8',
        content_preview: typeof bundle.content === 'string' ? bundle.content.slice(0, 300) + (bundle.content.length > 300 ? '…' : '') : ''
      });
    }
  } catch (e) {
    resultEl.innerHTML = `<div class="notice err"><strong>Parse error</strong> — ${escapeHtml(e.message)}. Check the input is a valid signed bundle or quine file.</div>`;
  }
};
async function renderVerifyResult(el, ok, meta) {
  const fp = (await sha256hex(b64dec(meta.pubkey))).slice(0, 16);
  el.innerHTML = `
    <div class="notice ${ok ? 'ok' : 'err'}" style="margin-top:20px">
      ${ok ? 'the signature matches the content and the embedded public key.' : 'the signature does NOT match. Content was altered, or signed by a different key.'}
    </div>
    <div class="key-block" style="margin-top:14px">
      <span class="kb-label">Algorithm</span>${escapeHtml(meta.algorithm)}
    </div>
    <div class="key-block">
      <span class="kb-label">Signer public key (base64)</span>${escapeHtml(meta.pubkey)}
    </div>
    <div class="key-block">
      <span class="kb-label">Signer fingerprint (SHA-256, first 16 hex)</span>${escapeHtml(fp)}
    </div>
    <div class="key-block">
      <span class="kb-label">Timestamp</span>${escapeHtml(meta.timestamp || '—')}
    </div>
    <div class="key-block">
      <span class="kb-label">Mode</span>${escapeHtml(meta.mode)}${meta.filename ? ' · file: ' + escapeHtml(meta.filename) : ''}${meta.encoding ? ' · encoding: ' + escapeHtml(meta.encoding) : ''}
    </div>
    ${meta.content_preview ? `<div class="key-block"><span class="kb-label">Content preview</span>${escapeHtml(meta.content_preview)}</div>` : ''}
    <p class="hint">Cross-check the fingerprint out-of-band (in person, via another channel) before trusting the identity behind the key.</p>
  `;
}
// ---------- UI: keys tab ----------
  if (currentKeys && !confirm('Replace existing keypair? Export first if you want to keep the current identity.')) return;
  await generateKeypair();
  alert('New keypair generated.');
};
  await ensureKeys();
  const data = {
    format: 'fallsignature-keypair-v1',
    algorithm: 'Ed25519',
    createdAt: currentKeys.createdAt,
    fingerprint: currentKeys.fingerprint,
    pubB64: currentKeys.pubB64,
    jwkPublic: currentKeys.jwkPub,
    jwkPrivate: currentKeys.jwkPriv,
    exportedAt: nowIso()
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'fallsignature-keypair-' + currentKeys.fingerprint.slice(0,8) + '.json'; a.click();
  URL.revokeObjectURL(url);
};
  const file = e.target.files[0]; if (!file) return;
  try {
    const text = await file.text();
    const data = JSON.parse(text);
    if (data.format !== 'fallsignature-keypair-v1') {
      if (!confirm('This file is not a FallSignature keypair export. Try to import anyway?')) return;
    }
    if (!data.jwkPublic || !data.jwkPrivate) throw new Error('missing jwk fields');
    if (!confirm('Overwrite the current keypair with the imported one?')) return;
    await idbPut('keys', 'jwkPub', data.jwkPublic);
    await idbPut('keys', 'jwkPriv', data.jwkPrivate);
    await idbPut('meta', 'createdAt', data.createdAt || nowIso());
    currentKeys = null;
    await loadKeypair();
    renderKeys();
    alert('Keypair imported.');
  } catch (err) {
    alert('Import failed: ' + err.message);
  }
});
  await ensureKeys();
  try { await navigator.clipboard.writeText(currentKeys.pubB64); alert('Public key copied.'); }
  catch (e) { alert('Copy failed.'); }
};
  if (!confirm('Wipe your keypair from this browser? Anything signed with it can still be verified using the public key, but you won\'t be able to sign as this identity again unless you re-import.')) return;
  if (!confirm('Are you sure? This is irreversible unless you exported.')) return;
  await wipeKeys();
  alert('Keys wiped.');
};
// ---------- tabs ----------
  t.onclick = () => {
    t.classList.add('on');
    if (t.dataset.view === 'keys') renderKeys();
  };
});
// ---------- bootstrap ----------
async function bootstrap() {
  const ok = await checkEd25519();
  if (!ok) {
    algoPills.forEach(p => { p.textContent = 'Ed25519 · unsupported'; p.classList.add('warn'); });
    // add notice everywhere
    ['view-sign', 'view-verify', 'view-keys'].forEach(id => {
      if (card) {
        const notice = document.createElement('div');
        notice.className = 'notice err';
        notice.innerHTML = `<strong>Browser compatibility</strong> — this browser does not expose Ed25519 via Web Crypto. Please use Chrome 113+, Edge 113+, Safari 17+, or Firefox 130+. Signing and verification are disabled.`;
        card.insertBefore(notice, card.firstChild);
      }
    });
    return;
  }
  await loadKeypair();
  renderKeys();
}
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
bootstrap();

// Named exports for the primary API surface
export { sha256hex };
export { checkEd25519 };
export { openDB };
export { idbPut };
export { idbGet };
export { idbDel };
export { generateKeypair };
export { loadKeypair };
export { ensureKeys };
export { wipeKeys };

export { DB_NAME };
export { QUINE_PLACEHOLDER };
