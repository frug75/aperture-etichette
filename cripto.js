/*
 * Aperture 3 – cifratura delle etichette pubbliche (AES-GCM 256, WebCrypto).
 * Ogni QR ha la sua chiave: sta solo nel QR (dopo il «#», che il browser non invia a nessun server).
 * Lo stesso file è usato dall'app e dalla pagina pubblica su GitHub Pages.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Cripto = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  const C = globalThis.crypto;
  const b64u = b => { let t = ''; for (let i = 0; i < b.length; i += 0x8000) t += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(t).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  const daB64u = t => { t = String(t).replace(/-/g, '+').replace(/_/g, '/'); while (t.length % 4) t += '='; const s = atob(t), b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return b; };
  const casuale = n => Array.from(C.getRandomValues(new Uint8Array(n)), x => x.toString(16).padStart(2, '0')).join('');
  const nuovaChiave = () => b64u(C.getRandomValues(new Uint8Array(32)));
  const chiave = (k, uso) => C.subtle.importKey('raw', daB64u(k), { name: 'AES-GCM' }, false, [uso]);
  async function cifra(oggetto, k) {
    const iv = C.getRandomValues(new Uint8Array(12));
    const dati = new Uint8Array(await C.subtle.encrypt({ name: 'AES-GCM', iv }, await chiave(k, 'encrypt'), new TextEncoder().encode(JSON.stringify(oggetto))));
    return JSON.stringify({ v: 1, iv: b64u(iv), dati: b64u(dati) });
  }
  async function decifra(testo, k) {
    const o = JSON.parse(testo);
    const b = await C.subtle.decrypt({ name: 'AES-GCM', iv: daB64u(o.iv) }, await chiave(k, 'decrypt'), daB64u(o.dati));
    return JSON.parse(new TextDecoder().decode(b));
  }
  return { casuale, nuovaChiave, cifra, decifra, b64u, daB64u };
});
