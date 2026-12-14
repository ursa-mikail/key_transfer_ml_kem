import React, { useEffect, useRef, useState } from 'react'
import { api } from './api.js'
import { getVault, runTransfer } from './proto.js'
import { useC, Empty, Copy } from './ui.jsx'

const STEPS = [
  ['m1', 'M1 · Service asks for its keys', 'Public key, fresh nonce, timestamp and MAC token go to the distributor.'],
  ['m2', 'M2 · Distributor replies', 'It checked identity, token and replay, encapsulated a fresh secret and encrypted the keys.'],
  ['kdf', 'Decapsulate and derive keys', 'The service recovers the shared secret with its private key and runs HKDF.'],
  ['aead', 'Verify and decrypt', 'The AES-GCM tag covers ct, nonce and both identities. Any change fails here.'],
  ['m3', 'M3 · Confirm delivery', 'A MAC over the transcript proves the service really decrypted.']]

export default function Lab() {
  const { services, info, q, refresh, toast, go } = useC()
  const vault = getVault()
  const usable = services.filter(s => vault[s.id])
  const [sid, setSid] = useState(q.get('auto') || ''), [tamper, setTamper] = useState(false), [run, setRun] = useState(false)
  const [st, setSt] = useState({}), [err, setErr] = useState(''), [res, setRes] = useState(null), [reveal, setReveal] = useState({}), [left, setLeft] = useState(0)
  const cur = useRef(null), started = useRef(false)
  const svc = services.find(s => s.id === sid)

  useEffect(() => { if (!sid && usable.length) setSid(usable[0].id) }, [services.length])
  useEffect(() => { if (res) { setLeft(45); const t = setInterval(() => setLeft(l => { if (l <= 1) { clearInterval(t); setRes(r => r && { ...r, payload: null }); return 0 } return l - 1 }), 1000); return () => clearInterval(t) } }, [res?.at])

  const start = async () => {
    if (!svc || !info) return
    setRun(true); setErr(''); setRes(null); setSt({}); setReveal({})
    try {
      const out = await runTransfer(vault[sid], info, { tamper }, (n, s, d) => { cur.current = n; setSt(p => ({ ...p, [n]: { s, d } })) })
      setRes({ ...out, at: Date.now() }); toast('Delivered and confirmed ✓')
    } catch (e) {
      setSt(p => ({ ...p, [cur.current]: { s: 'fail', d: { reason: e.message } } })); setErr(e.message)
    }
    setRun(false); refresh()
  }
  useEffect(() => { if (q.get('auto') && svc && info && !started.current) { started.current = true; start() } }, [svc?.id, info])

  const replay = async () => {
    try { await api('/protocol/init', 'POST', res.m1); toast('Unexpected: replay was accepted', 'bad') }
    catch (e) { toast(e.status === 409 ? 'Replay blocked (409): that nonce was already used ✓' : 'Rejected: ' + e.message, e.status === 409 ? 'ok' : 'bad') }
    refresh()
  }

  if (!services.length) return <div className="page"><Empty icon="⚡" title="Nothing to run yet" text="Register a service (generate it here) and add a key. The one-click demo on the Dashboard does both." action={<button className="btn primary" onClick={() => go('dashboard')}>Go to Dashboard</button>} /></div>
  return <div className="page">
    <div className="head"><div><h1>Transfer lab</h1><p>This browser plays the service. Pick one and watch each message of the handshake travel for real.</p></div></div>
    <section className="panel controls">
      <label className="field"><span>Service to act as</span>
        <select value={sid} onChange={e => setSid(e.target.value)} disabled={run}>
          {services.map(s => <option key={s.id} value={s.id} disabled={!vault[s.id]}>{s.name}{vault[s.id] ? '' : ' (private key is elsewhere)'}</option>)}
        </select>
        <small>{!usable.length ? 'No service here has its private key in this browser. Register one with “Generate here”.' : svc && !svc.key_ids.length ? 'This service has no granted keys yet. Grant one on the Services page first.' : svc ? `${svc.kem}${svc.hybrid ? ' + X25519' : ''} · ${svc.key_ids.length} key(s) granted` : ''}</small></label>
      <label className="check"><input type="checkbox" checked={tamper} disabled={run} onChange={e => setTamper(e.target.checked)} /><span><b>Attack test: flip one bit in the ciphertext</b><small>Proves tampering is caught and nothing is leaked.</small></span></label>
      <button className="btn primary big" disabled={run || !svc || !vault[sid] || !svc.key_ids.length || !svc.enabled} onClick={start}>{run ? 'Running…' : res || err ? 'Run again' : 'Run transfer'}</button>
    </section>
    <div className="grid2 lab">
      <section className="panel"><h3>Handshake</h3>
        <ol className="timeline">{STEPS.map(([k, t, d]) => { const x = st[k]; return <li key={k} className={x?.s || ''}><div className="dot">{x?.s === 'ok' ? '✓' : x?.s === 'fail' ? '✕' : x?.s === 'run' ? <i className="spin" /> : ''}</div>
          <div><b>{t}</b><p>{d}</p>{x?.d && <dl>{Object.entries(x.d).map(([a, b]) => <React.Fragment key={a}><dt>{a}</dt><dd>{String(b)}</dd></React.Fragment>)}</dl>}</div></li> })}</ol>
        {err && <div className="err big">{err}{tamper && <p>That is the correct result for a tampered message. The distributor will mark the transfer “expired” because no confirmation arrives.</p>}</div>}
      </section>
      <section className="panel"><h3>Delivered keys</h3>
        {res?.payload ? <>
          <p className="mute sm">Wipes from memory in <b>{left}s</b>. Copy what you need.</p>
          {res.payload.keys.map(k => <div className="kv" key={k.name}><div><b>{k.name}</b><small>version {k.version}</small></div>
            <code>{reveal[k.name] ? k.value : '•'.repeat(24)}</code>
            <button className="btn ghost sm" onClick={() => setReveal(r => ({ ...r, [k.name]: !r[k.name] }))}>{reveal[k.name] ? 'Hide' : 'Reveal'}</button><Copy text={k.value} /></div>)}
          <div className="row"><button className="btn ghost sm" onClick={replay}>Try a replay attack</button><button className="btn ghost sm" onClick={() => go('activity')}>See it in Activity</button></div></>
          : <Empty icon={res ? '⌛' : '✦'} title={res ? 'Wiped' : 'Waiting for a transfer'} text={res ? 'The decrypted keys were cleared from memory. Run again to fetch them.' : 'After the handshake completes, the decrypted keys appear here.'} />}
      </section>
    </div>
  </div>
}
