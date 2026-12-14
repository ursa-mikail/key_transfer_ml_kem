// Service-side MK-STP/v1 client. Mirrors backend/crypto.go byte for byte.
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem'
import { x25519 } from '@noble/curves/ed25519'
import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha256'
import { hmac } from '@noble/hashes/hmac'
import { api } from './api.js'

const P = 'MK-STP/v1'
export const KEMS = { 'ML-KEM-768': ml_kem768, 'ML-KEM-1024': ml_kem1024 }
const te = s => new TextEncoder().encode(s)
export const b64e = u => btoa(String.fromCharCode(...u))
export const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0))
export const hex = u => [...u].map(x => x.toString(16).padStart(2, '0')).join('')
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length } return o }
const lp = (...a) => cat(...a.map(x => { const l = new Uint8Array(4); new DataView(l.buffer).setUint32(0, x.length); return cat(l, x) }))
const mac = (k, d) => hmac(sha256, k, d)
const sleep = ms => new Promise(r => setTimeout(r, ms))
const EMPTY = new Uint8Array(0)

// ----- local "service vault": private seeds never leave this browser -----
export const getVault = () => { try { return JSON.parse(localStorage.getItem('mkstp.vault') || '{}') } catch { return {} } }
export const saveVault = v => localStorage.setItem('mkstp.vault', JSON.stringify(v))

export function newIdentity(kem) {
  const seed = crypto.getRandomValues(new Uint8Array(64)) // FIPS 203 seed d||z
  return { seed: b64e(seed), ek: b64e(KEMS[kem].keygen(seed).publicKey) }
}

export async function registerLocal(name, kem, hybrid) {
  const idn = newIdentity(kem)
  const r = await api('/services', 'POST', { name, kem, hybrid, ek: idn.ek })
  const v = getVault()
  v[r.id] = { id: r.id, name, kem, hybrid, seed: idn.seed, tokenSeed: r.token_seed, createdAt: Date.now() }
  saveVault(v)
  return r
}

export async function runTransfer(v, info, o, step) {
  const K = KEMS[v.kem]
  const { publicKey: ek, secretKey: dk } = K.keygen(b64d(v.seed))
  const idD = te(info.distributor_id), idI = te(v.id)
  const r = crypto.getRandomValues(new Uint8Array(32)), ts = Math.floor(Date.now() / 1000)
  let xpriv = null, xc = EMPTY
  if (v.hybrid) { xpriv = x25519.utils.randomPrivateKey(); xc = x25519.getPublicKey(xpriv) }
  const token = mac(b64d(v.tokenSeed), lp(te(P + ' transfer-init'), idD, idI, r, te(String(ts))))
  const m1 = { service_id: v.id, ek: b64e(ek), r: b64e(r), ts, token: b64e(token), x_pub: v.hybrid ? b64e(xc) : '' }
  const ok = async (n, d) => { step(n, 'ok', d); await sleep(420) }

  step('m1', 'run'); await sleep(350)
  const m2 = await api('/protocol/init', 'POST', m1)
  await ok('m1', { 'ML-KEM encapsulation key': `${ek.length} B · sha256 ${hex(sha256(ek)).slice(0, 16)}`, 'fresh nonce r': hex(r).slice(0, 24) + '…', timestamp: ts, 'MAC token': hex(token).slice(0, 24) + '…', 'X25519 public': v.hybrid ? hex(xc).slice(0, 24) + '…' : 'off (pure ML-KEM)' })

  step('m2', 'run'); await sleep(300)
  await ok('m2', { 'transfer id': m2.transfer_id, 'ciphertext ct': `${b64d(m2.ct).length} B`, 'AEAD nonce': hex(b64d(m2.nonce)), 'encrypted payload C': `${b64d(m2.c).length} B`, 'tag τ': hex(b64d(m2.tag)) })

  step('kdf', 'run'); await sleep(300)
  let ct = b64d(m2.ct)
  if (o.tamper) { ct = ct.slice(); ct[7] ^= 1 }
  const ss = K.decapsulate(ct, dk) // implicit rejection: never throws on a bad ciphertext
  const xs = v.hybrid ? b64d(m2.x_pub) : EMPTY
  const xss = v.hybrid ? x25519.getSharedSecret(xpriv, xs) : EMPTY
  const okm = hkdf(sha256, cat(ss, xss), r, lp(te(P + '/kdf'), te(v.kem), idD, idI, ct, xc, xs), 64)
  const kenc = okm.slice(0, 32), kauth = okm.slice(32)
  await ok('kdf', { 'shared secret ss': hex(ss).slice(0, 12) + '… (32 B, wiped after use)', ...(v.hybrid ? { 'X25519 secret': hex(xss).slice(0, 12) + '…' } : {}), 'K_enc': hex(kenc).slice(0, 12) + '…', 'K_auth': hex(kauth).slice(0, 12) + '…', 'ciphertext tampered': o.tamper ? 'YES (1 bit flipped)' : 'no' })

  step('aead', 'run'); await sleep(300)
  let payload
  try {
    const key = await crypto.subtle.importKey('raw', kenc, 'AES-GCM', false, ['decrypt'])
    const c = b64d(m2.c), tag = b64d(m2.tag)
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(m2.nonce), additionalData: lp(ct, r, idD, idI, xs) }, key, cat(c, tag))
    payload = JSON.parse(new TextDecoder().decode(pt))
  } catch { throw Object.assign(new Error('AEAD verification failed. Aborting with no diagnostics, exactly as the protocol requires.'), { step: 'aead' }) }
  await ok('aead', { 'tag check': 'valid', 'keys recovered': payload.keys.length, 'issued at': payload.issued_at })

  step('m3', 'run'); await sleep(300)
  const confirm = mac(kauth, lp(te('MK-STP-confirm'), ct, b64d(m2.c), b64d(m2.tag)))
  await api('/protocol/confirm', 'POST', { transfer_id: m2.transfer_id, confirm: b64e(confirm) })
  for (const b of [ss, xss, kenc, kauth, okm]) b.fill(0)
  await ok('m3', { 'confirmation tag': hex(confirm).slice(0, 24) + '…', 'distributor verdict': 'accepted: service proved possession of dk' })
  return { payload, m1 }
}
