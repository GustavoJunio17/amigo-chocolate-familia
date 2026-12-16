export const $ = i => document.getElementById(i);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));

export function msg(el, t, k) { const m = $(el); m.textContent = t; m.className = 'msg' + (k ? ' ' + k : ''); }

export const fmt = iso => {
  if (!iso) return 'a definir';
  const d = new Date(iso);
  return d.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' }) + ' ' + d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
};

export async function api(rota, dados) {
  const r = await fetch('/api/' + rota, dados && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(dados) })
    .catch(() => { throw new Error('Sem conexão com o sorteio.'); });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.erro || 'Erro no servidor. Tente de novo.'), { status: r.status });
  return j;
}

// Busca o estado a cada 10s e só avisa quando algo mudou, para não fechar o seletor de nomes aberto.
export function acompanhar(aoMudar, aoFalhar) {
  let ultimo;
  const atualizar = async () => {
    try {
      const e = await api('estado'), s = JSON.stringify(e);
      if (s !== ultimo) { ultimo = s; aoMudar(e); }
    } catch (err) { if (!ultimo) aoFalhar(err); }
  };
  setInterval(atualizar, 10000);
  return atualizar;
}

async function aesKey(secret, salt, use) {
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, use);
}

// Prova ao servidor que a pessoa sabe a palavra secreta, sem enviar a palavra nem a chave do cadeado.
export async function provar(secret, saltB64) {
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array([...unb(saltB64), ...enc.encode('prova')]);
  return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, base, 256));
}

export async function criarCadeado(secret) {
  const kp = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
  const salt = rnd(16), iv = rnd(12);
  const priv = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(secret, salt, ['encrypt']), await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  return {
    pub: b64(await crypto.subtle.exportKey('spki', kp.publicKey)),
    priv: b64(priv), salt: b64(salt), iv: b64(iv),
    prova: await provar(secret, b64(salt)),
  };
}

export async function abrirCadeado(secret, salt, { priv, iv, resultado }) {
  const k = await aesKey(secret, unb(salt), ['decrypt']);
  const pkcs8 = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb(iv) }, k, unb(priv));
  const pk = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
  return dec.decode(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, pk, unb(resultado)));
}
