// util.js · byte / base64 / hash helpers · verbatim from source

export function b64enc(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return (typeof btoa !== 'undefined')
    ? btoa(s)
    : Buffer.from(bytes).toString('base64');
}

export function b64dec(s) {
  if (typeof atob !== 'undefined') {
    const bin = atob(s);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  return new Uint8Array(Buffer.from(s, 'base64'));
}

export const enc = new TextEncoder();
export const dec = new TextDecoder();
export const nowIso = () => new Date().toISOString();

export async function sha256hex(bytes) {
  const h = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(h)).map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function isEd25519Supported() {
  try {
    const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    return !!(kp && kp.privateKey && kp.publicKey);
  } catch { return false; }
}
