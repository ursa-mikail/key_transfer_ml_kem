import React, { useEffect, useRef, useState } from 'react'
import { api } from './api.js'
import { useC, Modal, Copy, Badge, Empty, Fp, Field, ago, statusKind } from './ui.jsx'
import { getVault, saveVault, registerLocal, newIdentity } from './proto.js'

function SeedModal({ s, onClose }) {
  return <Modal title={`Token seed for ${s.name}`} onClose={onClose}>
    <p>This secret authenticates the service's first message. <b>It is shown once.</b> Store it next to the service's private key.</p>
    <div className="secret"><code>{s.token_seed}</code><Copy text={s.token_seed} /></div>
    {s.local && <p className="ok-note">✓ Saved in this browser's vault, so the Transfer lab can already use it.</p>}
    {!s.local && <p className="mute">Service id: <code>{s.id}</code>. Give both to the service. See “How it works” for exactly how it uses them.</p>}
    <footer><button className="btn primary" onClick={onClose}>I stored it</button></footer>
  </Modal>
}

function Wizard({ onClose, onDone }) {
  const { refresh, toast } = useC()
  const [step, setStep] = useState(1), [mode, setMode] = useState('local'), [name, setName] = useState(''), [kem, setKem] = useState('ML-KEM-768'), [hybrid, setHybrid] = useState(true), [ek, setEk] = useState(''), [busy, setBusy] = useState(false)
  const ready = name.trim() && (mode === 'local' || ek.trim())
  const submit = async () => {
    setBusy(true)
    try {
      const r = mode === 'local' ? await registerLocal(name.trim(), kem, hybrid) : await api('/services', 'POST', { name: name.trim(), kem, hybrid, ek: ek.trim() })
      await refresh(); onDone({ id: r.id, name: name.trim(), token_seed: r.token_seed, local: mode === 'local' })
    } catch (e) { toast(e.message, 'bad') }
    setBusy(false)
  }
  return <Modal title="Register a service" onClose={onClose} wide>
    <div className="wiz">{['How is it created?', 'Settings'].map((t, i) => <span key={t} className={step === i + 1 ? 'on' : step > i + 1 ? 'done' : ''}>{t}</span>)}</div>
    {step === 1 && <>
      <div className="choices">
        <button className={mode === 'local' ? 'on' : ''} onClick={() => setMode('local')}><b>Generate here</b><small>Recommended to learn and test. The private key is created in this browser, so the Transfer lab can act as the service.</small></button>
        <button className={mode === 'paste' ? 'on' : ''} onClick={() => setMode('paste')}><b>Paste a public key</b><small>For a real external service. You paste its ML-KEM encapsulation key (base64). Its private key never reaches us.</small></button>
      </div>
      <footer><button className="btn primary" onClick={() => setStep(2)}>Continue</button></footer></>}
    {step === 2 && <>
      <Field label="Service name" hint="Anything you will recognise, such as billing-worker."><input autoFocus value={name} onChange={e => setName(e.target.value)} maxLength={60} placeholder="billing-worker" /></Field>
      <Field label="Strength" hint="768 matches AES-192 level and suits most keys. 1024 matches AES-256 level and is slightly bigger."><select value={kem} onChange={e => setKem(e.target.value)}><option>ML-KEM-768</option><option>ML-KEM-1024</option></select></Field>
      <label className="check"><input type="checkbox" checked={hybrid} onChange={e => setHybrid(e.target.checked)} /><span><b>Hybrid with X25519 (recommended)</b><small>The key stays safe as long as either algorithm holds. Cannot be changed later.</small></span></label>
      {mode === 'paste' && <Field label="Encapsulation key (base64)" hint={`Exactly what ML-KEM.KeyGen outputs as ek. ${kem === 'ML-KEM-768' ? '1184' : '1568'} bytes before base64.`}><textarea rows={4} value={ek} onChange={e => setEk(e.target.value)} placeholder="MIIB…" /></Field>}
      <footer><button className="btn ghost" onClick={() => setStep(1)}>Back</button><button className="btn primary" disabled={!ready || busy} onClick={submit}>{busy ? 'Registering…' : 'Register service'}</button></footer></>}
  </Modal>
}

function Grants({ s, onClose }) {
  const { keys, refresh, toast } = useC()
  const [sel, setSel] = useState(new Set(s.key_ids))
  const save = async () => { try { await api(`/services/${s.id}/grants`, 'PUT', { key_ids: [...sel] }); await refresh(); toast('Grants saved'); onClose() } catch (e) { toast(e.message, 'bad') } }
  return <Modal title={`Keys ${s.name} may receive`} onClose={onClose}>
    {!keys.length ? <Empty icon="✦" title="No keys yet" text="Add a static key first, then come back to grant it." action={<button className="btn primary" onClick={() => { onClose(); location.hash = '/keys' }}>Add a key</button>} /> :
      <div className="list">{keys.map(k => <label className="check" key={k.id}><input type="checkbox" checked={sel.has(k.id)} onChange={e => { const n = new Set(sel); e.target.checked ? n.add(k.id) : n.delete(k.id); setSel(n) }} /><span><b>{k.name}</b><small>v{k.version} · <Fp v={k.fp} /></small></span></label>)}</div>}
    <footer><button className="btn ghost" onClick={onClose}>Cancel</button><button className="btn primary" onClick={save}>Save grants</button></footer>
  </Modal>
}

export function Services() {
  const { services, keys, refresh, toast, go } = useC()
  const [wiz, setWiz] = useState(false), [grant, setGrant] = useState(null), [seed, setSeed] = useState(null), [ekFor, setEkFor] = useState(null), [ek, setEk] = useState(''), [del, setDel] = useState(null)
  const vault = getVault(), file = useRef()
  const act = async (fn, msg) => { try { await fn(); await refresh(); msg && toast(msg) } catch (e) { toast(e.message, 'bad') } }
  const rotToken = s => act(async () => { const r = await api(`/services/${s.id}/rotate-token`, 'POST'); const v = getVault(); if (v[s.id]) { v[s.id].tokenSeed = r.token_seed; saveVault(v) } setSeed({ ...s, token_seed: r.token_seed, local: !!v[s.id] }) })
  const rotEk = s => { if (vault[s.id]) act(async () => { const idn = newIdentity(s.kem); await api(`/services/${s.id}`, 'PATCH', { ek: idn.ek }); const v = getVault(); v[s.id].seed = idn.seed; saveVault(v) }, 'New key pair generated and pinned') ; else { setEk(''); setEkFor(s) } }
  const exportV = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(getVault(), null, 2)], { type: 'application/json' })); a.download = 'mkstp-service-vault.json'; a.click() }
  const importV = async e => { try { const j = JSON.parse(await e.target.files[0].text()); saveVault({ ...getVault(), ...j }); toast('Vault imported'); refresh() } catch { toast('That file is not a vault backup', 'bad') } e.target.value = '' }
  return <div className="page">
    <div className="head"><div><h1>Services</h1><p>Each service owns an ML-KEM key pair. We pin its public key and only ever deliver keys to that exact holder.</p></div>
      <div className="row"><button className="btn ghost sm" onClick={exportV} title="Download private seeds held in this browser">Back up vault</button><button className="btn ghost sm" onClick={() => file.current.click()}>Restore vault</button><input ref={file} type="file" accept="application/json" hidden onChange={importV} /><button className="btn primary" onClick={() => setWiz(true)}>Register service</button></div></div>
    {!services.length ? <Empty icon="⬡" title="No services yet" text="Register the first one. It takes about ten seconds and generates its key pair for you." action={<button className="btn primary" onClick={() => setWiz(true)}>Register service</button>} /> :
      <div className="cards">{services.map(s => <section className={'panel svc' + (s.enabled ? '' : ' off')} key={s.id}>
        <div className="top"><h3>{s.name}</h3><Badge kind={s.enabled ? 'ok' : 'bad'}>{s.enabled ? 'active' : 'disabled'}</Badge></div>
        <div className="meta"><Badge kind="gold">{s.kem}</Badge>{s.hybrid && <Badge kind="gold">+ X25519</Badge>}<Badge kind={vault[s.id] ? 'ok' : 'mute'}>{vault[s.id] ? 'private key in this browser' : 'external service'}</Badge></div>
        <dl><dt>Pinned key</dt><dd><Fp v={s.ek_fp} /></dd><dt>Granted</dt><dd>{s.key_ids.length ? keys.filter(k => s.key_ids.includes(k.id)).map(k => k.name).join(', ') : <span className="warn-t">nothing yet: grant a key</span>}</dd><dt>Last delivery</dt><dd>{ago(s.last_transfer_at)}</dd><dt>Service id</dt><dd><code>{s.id}</code></dd></dl>
        <div className="row wrap">
          <button className="btn primary sm" onClick={() => setGrant(s)}>Grant keys</button>
          {vault[s.id] && s.enabled && s.key_ids.length > 0 && <button className="btn gold sm" onClick={() => go('lab?auto=' + s.id)}>Run transfer</button>}
          <button className="btn ghost sm" onClick={() => act(() => api(`/services/${s.id}`, 'PATCH', { enabled: !s.enabled }), s.enabled ? 'Disabled: transfers are now rejected' : 'Enabled')}>{s.enabled ? 'Disable' : 'Enable'}</button>
          <button className="btn ghost sm" onClick={() => rotToken(s)}>New token</button>
          <button className="btn ghost sm" onClick={() => rotEk(s)}>New key pair</button>
          <button className="btn danger sm" onClick={() => setDel(s)}>Delete</button>
        </div></section>)}</div>}
    {wiz && <Wizard onClose={() => setWiz(false)} onDone={r => { setWiz(false); setSeed(r) }} />}
    {grant && <Grants s={grant} onClose={() => setGrant(null)} />}
    {seed && <SeedModal s={seed} onClose={() => { const s = seed; setSeed(null); if (s.id && !services.find(x => x.id === s.id)?.key_ids.length && s.local !== undefined) toast(keys.length ? 'Next: grant this service a key' : 'Next: add a static key') }} />}
    {ekFor && <Modal title={`New public key for ${ekFor.name}`} onClose={() => setEkFor(null)}><Field label="Encapsulation key (base64)" hint="Paste the new ek. The old one stops working immediately."><textarea rows={4} value={ek} onChange={e => setEk(e.target.value)} /></Field><footer><button className="btn primary" disabled={!ek.trim()} onClick={() => act(() => api(`/services/${ekFor.id}`, 'PATCH', { ek: ek.trim() }), 'Public key replaced').then(() => setEkFor(null))}>Replace key</button></footer></Modal>}
    {del && <Modal title="Delete service?" onClose={() => setDel(null)}><p><b>{del.name}</b> will lose access and its grants are removed. Past transfers stay in the activity log.</p><footer><button className="btn ghost" onClick={() => setDel(null)}>Keep it</button><button className="btn danger" onClick={() => act(async () => { await api(`/services/${del.id}`, 'DELETE'); const v = getVault(); delete v[del.id]; saveVault(v) }, 'Service deleted').then(() => setDel(null))}>Delete service</button></footer></Modal>}
  </div>
}

export function Keys() {
  const { keys, refresh, toast, go, services } = useC()
  const [add, setAdd] = useState(false), [f, setF] = useState({ name: '', description: '', value: '' }), [rot, setRot] = useState(null), [rv, setRv] = useState(''), [del, setDel] = useState(null)
  const act = async (fn, msg) => { try { await fn(); await refresh(); toast(msg) } catch (e) { toast(e.message, 'bad') } }
  return <div className="page">
    <div className="head"><div><h1>Static keys</h1><p>The secrets you distribute. They are encrypted at rest and never shown again. You see only a fingerprint.</p></div><button className="btn primary" onClick={() => setAdd(true)}>Add static key</button></div>
    {!keys.length ? <Empty icon="✦" title="No static keys yet" text="Add the API key or token a service needs. Leave the value empty to generate a strong random one." action={<button className="btn primary" onClick={() => setAdd(true)}>Add static key</button>} /> :
      <section className="panel"><table><thead><tr><th>Name</th><th>Version</th><th>Fingerprint</th><th>Given to</th><th>Updated</th><th /></tr></thead><tbody>{keys.map(k => <tr key={k.id}>
        <td><b>{k.name}</b><div className="mute sm">{k.description}</div></td><td>v{k.version}</td><td><Fp v={k.fp} /></td>
        <td>{k.grants ? `${k.grants} service(s)` : <button className="link warn-t" onClick={() => go('services')}>nobody: grant it</button>}</td><td className="mute">{ago(k.updated_at)}</td>
        <td className="acts"><button className="btn ghost sm" onClick={() => { setRv(''); setRot(k) }}>Rotate</button><button className="btn danger sm" onClick={() => setDel(k)}>Delete</button></td></tr>)}</tbody></table></section>}
    {add && <Modal title="Add static key" onClose={() => setAdd(false)}>
      <Field label="Name"><input autoFocus value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="payments-api-key" /></Field>
      <Field label="What is it for? (optional)"><input value={f.description} onChange={e => setF({ ...f, description: e.target.value })} /></Field>
      <Field label="Value" hint="Leave empty to generate 256 random bits. Stored AES-256-GCM encrypted."><input type="password" value={f.value} onChange={e => setF({ ...f, value: e.target.value })} autoComplete="off" /></Field>
      <footer><button className="btn primary" disabled={!f.name.trim()} onClick={() => act(() => api('/keys', 'POST', f), 'Key added. Next: grant it to a service').then(() => { setAdd(false); setF({ name: '', description: '', value: '' }) })}>Add key</button></footer></Modal>}
    {rot && <Modal title={`Rotate ${rot.name}`} onClose={() => setRot(null)}><p>Creates version {rot.version + 1}. Services receive it on their next transfer. Old versions are kept encrypted.</p>
      <Field label="New value" hint="Leave empty to generate."><input type="password" value={rv} onChange={e => setRv(e.target.value)} autoComplete="off" /></Field>
      <footer><button className="btn primary" onClick={() => act(() => api(`/keys/${rot.id}/rotate`, 'POST', { value: rv }), 'Rotated: ' + (services.filter(s => s.key_ids.includes(rot.id)).length || 'no') + ' service(s) should fetch it again').then(() => setRot(null))}>Rotate key</button></footer></Modal>}
    {del && <Modal title="Delete key?" onClose={() => setDel(null)}><p><b>{del.name}</b> and all its versions are erased. Services keep what they already received.</p><footer><button className="btn ghost" onClick={() => setDel(null)}>Keep it</button><button className="btn danger" onClick={() => act(() => api(`/keys/${del.id}`, 'DELETE'), 'Key deleted').then(() => setDel(null))}>Delete key</button></footer></Modal>}
  </div>
}

export function Activity() {
  const { transfers } = useC()
  const [tab, setTab] = useState('transfers'), [audit, setAudit] = useState([])
  useEffect(() => { const l = () => api('/audit').then(setAudit).catch(() => { }); l(); const t = setInterval(l, 4000); return () => clearInterval(t) }, [])
  return <div className="page">
    <div className="head"><div><h1>Activity</h1><p>Every handshake and every admin action, newest first. Updates live.</p></div>
      <div className="tabs"><button className={tab === 'transfers' ? 'on' : ''} onClick={() => setTab('transfers')}>Transfers</button><button className={tab === 'audit' ? 'on' : ''} onClick={() => setTab('audit')}>Audit log</button></div></div>
    <section className="panel">{tab === 'transfers' ? (transfers.length ? <table><thead><tr><th>Service</th><th>Suite</th><th>Keys</th><th>Status</th><th>When</th><th>Detail</th></tr></thead><tbody>{transfers.map(t => <tr key={t.id}><td><b>{t.service_name}</b></td><td className="mute">{t.kem}{t.hybrid ? ' + X25519' : ''}</td><td>{t.key_count}</td><td><Badge kind={statusKind(t.status)}>{t.status}</Badge></td><td className="mute">{ago(t.created_at)}</td><td className="mute sm">{t.detail || (t.status === 'pending' ? 'waiting for the service to confirm' : 'service confirmed decryption')}</td></tr>)}</tbody></table> : <Empty icon="≋" title="Nothing here yet" text="Transfers appear the moment a service starts one." />)
      : <table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Subject</th><th>Detail</th></tr></thead><tbody>{audit.map(a => <tr key={a.id}><td className="mute">{new Date(a.at).toLocaleTimeString()}</td><td>{a.actor}</td><td><Badge kind={/rejected|failed|replay/.test(a.action) ? 'bad' : /confirmed|login$/.test(a.action) ? 'ok' : 'mute'}>{a.action}</Badge></td><td>{a.subject}</td><td className="mute sm">{a.detail}</td></tr>)}</tbody></table>}</section>
  </div>
}

export function Protocol() {
  const Msg = ({ a, b, t, d }) => <div className="msg"><span>{a}</span><i>──── {t} ────▶</i><span>{b}</span><p>{d}</p></div>
  return <div className="page prose">
    <div className="head"><div><h1>How it works</h1><p>MK-STP moves a static key to a service inside a one-time post-quantum envelope.</p></div></div>
    <section className="panel"><h3>The three messages</h3>
      <Msg a="Service" b="Distributor" t="M1" d="Its ML-KEM public key, a fresh random nonce r, a timestamp, an HMAC token proving it was provisioned here, and (hybrid) an X25519 public key." />
      <div className="msg flip"><span>Distributor</span><i>──── M2 ────▶</i><span>Service</span><p>Encapsulates a fresh secret to the pinned key (ciphertext ct), derives K_enc and K_auth, and encrypts the static keys with AES-256-GCM. The secrets are wiped right after.</p></div>
      <Msg a="Service" b="Distributor" t="M3" d="Decapsulates, verifies the AEAD tag, then sends a confirmation MAC over the whole transcript. Only now is the transfer marked delivered." />
    </section>
    <div className="grid2">
      <section className="panel"><h3>What protects you</h3><ul className="tips">
        <li><b>Confidentiality:</b> keys travel under AES-256-GCM with a one-time key from ML-KEM (IND-CCA2).</li>
        <li><b>Pinned identity:</b> M1's public key must equal the one registered, or the request is rejected.</li>
        <li><b>Token:</b> M1 carries an HMAC only a provisioned service can compute, so strangers cannot trigger work.</li>
        <li><b>Anti-replay:</b> nonce r is single-use inside a ±5 minute window, and it is bound into the key derivation.</li>
        <li><b>Transcript binding:</b> ct, r and both identities are authenticated data. Any change breaks the tag.</li>
        <li><b>Hybrid:</b> X25519 is mixed in, so both must fall for the secret to fall. Downgrades are refused.</li>
        <li><b>Uniform failure:</b> before authentication every error is the same “transfer rejected”. Reasons go to the audit log only.</li>
        <li><b>At rest:</b> static keys are sealed with a master key kept in a separate volume from the database.</li></ul></section>
      <section className="panel"><h3>Encodings (for implementers)</h3><pre>{`lp(a,b,…)  = for each part: uint32-BE length ‖ bytes
token      = HMAC-SHA256(T, lp("MK-STP/v1 transfer-init", IDd, IDi, r, ts))
okm        = HKDF-SHA256(ikm = ss ‖ xss, salt = r,
               info = lp("MK-STP/v1/kdf", kem, IDd, IDi, ct, xClient, xServer), 64)
K_enc = okm[0:32]   K_auth = okm[32:64]
AAD        = lp(ct, r, IDd, IDi, xServer)
C ‖ τ      = AES-256-GCM(K_enc, nonce, payload, AAD)   (τ = last 16 bytes)
confirm    = HMAC-SHA256(K_auth, lp("MK-STP-confirm", ct, C, τ))
ts = unix seconds as decimal text · all binary fields base64 in JSON
xClient/xServer are empty when hybrid is off`}</pre></section>
    </div>
    <section className="panel"><h3>HTTP API for a real service</h3><pre>{`GET  /api/protocol/info      → {distributor_id, kems, …}      (IDd comes from here)
POST /api/protocol/init      {service_id, ek, r, ts, token, x_pub}
                             → {transfer_id, kem, ct, x_pub, nonce, c, tag}
POST /api/protocol/confirm   {transfer_id, confirm}           → {ok:true}

Steps for the service:
 1. Call info, build M1 from your stored ek, a new 32-byte r, ts and your token seed T.
 2. Verify M2: ss = ML-KEM.Decaps(dk, ct). Run X25519 with x_pub if hybrid.
 3. Derive K_enc/K_auth, AES-GCM-decrypt c‖tag. On failure stop silently.
 4. Send confirm within 2 minutes. 409 on init means replay or no keys granted.`}</pre>
      <p className="mute sm">The Transfer lab runs exactly this code in your browser (frontend/src/proto.js), so it doubles as a reference implementation.</p></section>
  </div>
}
