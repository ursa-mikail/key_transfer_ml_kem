import React, { useCallback, useEffect, useState } from 'react'
import { api, hasToken, setToken } from './api.js'
import { Ctx, useC, Count, Empty, Badge, statusKind, ago } from './ui.jsx'
import { getVault, registerLocal } from './proto.js'
import { Services, Keys, Activity, Protocol } from './Pages.jsx'
import Lab from './Lab.jsx'

const NAV = [['dashboard', '◈', 'Dashboard'], ['services', '⬡', 'Services'], ['keys', '✦', 'Static keys'], ['lab', '⚡', 'Transfer lab'], ['activity', '≋', 'Activity'], ['protocol', '⌘', 'How it works']]
const route = () => { const [p, q] = (location.hash.slice(2) || 'dashboard').split('?'); return { page: NAV.some(n => n[0] === p) ? p : 'dashboard', q: new URLSearchParams(q || '') } }

function Login({ onDone }) {
  const [pw, setPw] = useState(''), [err, setErr] = useState(''), [busy, setBusy] = useState(false)
  const go = async e => {
    e.preventDefault(); setBusy(true); setErr('')
    try { const r = await api('/login', 'POST', { password: pw }); setToken(r.token); onDone() } catch (x) { setErr(x.message) }
    setBusy(false)
  }
  return <div className="login"><form onSubmit={go} className="login-card">
    <div className="vault-door"><span /><span /><span /></div>
    <h1>MK-STP Vault</h1>
    <p>Hand static access keys to your services without ever sending them in the clear. Post-quantum protected.</p>
    <input type="password" autoFocus placeholder="Admin password" value={pw} onChange={e => setPw(e.target.value)} aria-label="Admin password" />
    {err && <div className="err">{err}</div>}
    <button className="btn primary" disabled={busy || !pw}>{busy ? 'Unlocking…' : 'Unlock vault'}</button>
    <small>Don't know it? In the folder you started from, the <code>up</code> command prints it. Starting again with <code>up</code> prints it again.</small>
  </form></div>
}

function Dashboard() {
  const { ov, services, keys, transfers, go, refresh, toast } = useC()
  const [busy, setBusy] = useState(false)
  const vault = getVault()
  const hasGrant = services.some(s => s.key_ids.length)
  const steps = [
    ['Register a service', services.length > 0, 'services', 'Create a service identity (its ML-KEM key pair)'],
    ['Add a static key', keys.length > 0, 'keys', 'The secret you want to hand out'],
    ['Grant access', hasGrant, 'services', 'Choose which service may receive which key'],
    ['Run a transfer', (ov?.confirmed || 0) > 0, 'lab', 'Watch the 3-message handshake deliver the key']]
  const next = steps.find(s => !s[1])
  const demo = async () => {
    setBusy(true)
    try {
      const t = Math.random().toString(36).slice(2, 6)
      const s = await registerLocal('demo-service-' + t, 'ML-KEM-768', true)
      const k = await api('/keys', 'POST', { name: 'demo-api-key-' + t, description: 'Created by the one-click demo', value: '' })
      await api(`/services/${s.id}/grants`, 'PUT', { key_ids: [k.id] })
      await refresh(); go('lab?auto=' + s.id)
    } catch (e) { toast(e.message, 'bad') }
    setBusy(false)
  }
  const S = services, K = keys
  const hy = S.length ? S.filter(s => s.hybrid).length / S.length : 0
  const fresh = K.length ? K.filter(k => Date.now() - new Date(k.updated_at) < 90 * 864e5).length / K.length : 0
  const proven = S.length ? S.filter(s => s.last_transfer_at).length / S.length : 0
  const score = S.length || K.length ? Math.round(40 * hy + 30 * fresh + 30 * proven) : 0
  const tips = [
    S.length && hy < 1 && `${S.filter(s => !s.hybrid).length} service(s) use pure ML-KEM. Re-register with hybrid X25519 on for defense in depth.`,
    K.length && fresh < 1 && `${K.filter(k => Date.now() - new Date(k.updated_at) > 90 * 864e5).length} key(s) are older than 90 days. Rotate them.`,
    S.length && proven < 1 && `${S.filter(s => !s.last_transfer_at).length} service(s) have never completed a transfer.`].filter(Boolean)
  const series = ov?.series || [], max = Math.max(1, ...series.map(d => d.n))
  return <div className="page">
    <div className="hero">
      <div>
        <h1>{next ? 'Let’s get your first key delivered.' : 'Your vault is live.'}</h1>
        <p>{next ? <>Next step: <b>{next[0]}</b>. {next[3]}.</> : 'Every key moves through a fresh post-quantum handshake. Nothing sensitive crosses the wire in plaintext.'}</p>
        <div className="row">
          {next && <button className="btn primary" onClick={() => go(next[2])}>{next[0]}</button>}
          {!S.length && !K.length && <button className="btn gold" disabled={busy} onClick={demo}>{busy ? 'Building demo…' : '⚡ One-click demo'}</button>}
          {!next && <button className="btn primary" onClick={() => go('lab')}>Run another transfer</button>}
        </div>
      </div>
      <div className="ring" style={{ '--p': score }} title="Hardening score">
        <svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" className="track" /><circle cx="60" cy="60" r="52" className="bar" pathLength="100" strokeDasharray={`${score} 100`} /></svg>
        <div><strong><Count n={score} /></strong><small>hardening</small></div>
      </div>
    </div>
    <ol className="steps">{steps.map((s, i) => <li key={i} className={s[1] ? 'done' : s === next ? 'now' : ''}><button onClick={() => go(s[2])}><span>{s[1] ? '✓' : i + 1}</span>{s[0]}</button></li>)}</ol>
    <div className="stats">
      {[['Services', ov?.services], ['Static keys', ov?.keys], ['Grants', ov?.grants], ['Delivered', ov?.confirmed], ['Failed / expired', ov?.failed]].map(([l, n]) => <div className="stat" key={l}><strong><Count n={n || 0} /></strong><span>{l}</span></div>)}
    </div>
    <div className="grid2">
      <section className="panel"><h3>Deliveries, last 14 days</h3>
        <div className="bars">{series.map(d => <div key={d.day} title={`${d.day}: ${d.n}`}><i style={{ height: 8 + (d.n / max) * 92 + '%', opacity: d.n ? 1 : .25 }} /><small>{d.day.slice(3)}</small></div>)}</div>
      </section>
      <section className="panel"><h3>Make it tighter</h3>
        {tips.length ? <ul className="tips">{tips.map((t, i) => <li key={i}>{t}</li>)}</ul> : <p className="mute">{S.length || K.length ? 'Nothing to fix. Everything is hybrid, fresh and proven.' : 'Tips appear once you add a service and a key.'}</p>}
        <p className="mute sm">Score = hybrid services (40) + keys rotated in 90 days (30) + services with a proven transfer (30).</p>
      </section>
    </div>
    <section className="panel"><h3>Latest transfers</h3>
      {transfers.length ? <table><tbody>{transfers.slice(0, 6).map(t => <tr key={t.id}><td><b>{t.service_name}</b></td><td className="mute">{t.kem}{t.hybrid ? ' + X25519' : ''}</td><td>{t.key_count} key(s)</td><td><Badge kind={statusKind(t.status)}>{t.status}</Badge></td><td className="mute">{ago(t.created_at)}</td></tr>)}</tbody></table>
        : <Empty icon="⚡" title="No transfers yet" text="Run one in the Transfer lab and watch each message light up." action={<button className="btn primary" onClick={() => go('lab')}>Open Transfer lab</button>} />}
    </section>
  </div>
}

export default function App() {
  const [authed, setAuthed] = useState(hasToken())
  const [r, setR] = useState(route())
  const [d, setD] = useState({ services: [], keys: [], transfers: [], ov: null, info: null })
  const [toasts, setToasts] = useState([])
  useEffect(() => { const f = () => setR(route()); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f) }, [])
  const toast = useCallback((msg, kind = 'ok') => { const id = Math.random(); setToasts(t => [...t, { id, msg, kind }]); setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 4500) }, [])
  const refresh = useCallback(async () => {
    try {
      const [services, keys, transfers, ov, info] = await Promise.all([api('/services'), api('/keys'), api('/transfers'), api('/overview'), api('/protocol/info')])
      setD({ services: services.map(x => ({ ...x, key_ids: x.key_ids || [] })), keys, transfers, ov: { ...ov, series: ov.series || [] }, info })
    } catch (e) { if (e.status === 0) toast(e.message, 'bad') }
  }, [])
  useEffect(() => { if (!authed) return; refresh(); const t = setInterval(refresh, 4000); return () => clearInterval(t) }, [authed])
  if (!authed) return <Login onDone={() => setAuthed(true)} />
  const go = p => { location.hash = '/' + p }
  const ctx = { ...d, refresh, toast, go, q: r.q }
  const Page = { dashboard: Dashboard, services: Services, keys: Keys, lab: Lab, activity: Activity, protocol: Protocol }[r.page]
  return <Ctx.Provider value={ctx}>
    <div className="shell">
      <nav>
        <div className="brand"><div className="vault-door sm"><span /><span /></div><b>MK-STP</b><small>Vault</small></div>
        {NAV.map(([k, i, l]) => <a key={k} href={'#/' + k} className={r.page === k ? 'on' : ''}><span>{i}</span>{l}</a>)}
        <div className="grow" />
        <button className="btn ghost sm" onClick={() => { setToken(''); location.reload() }}>Lock vault</button>
      </nav>
      <main key={r.page}><Page /></main>
    </div>
    <div className="toasts" aria-live="polite">{toasts.map(t => <div key={t.id} className={'toast ' + t.kind}>{t.msg}</div>)}</div>
  </Ctx.Provider>
}
