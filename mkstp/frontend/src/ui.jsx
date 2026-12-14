import React, { createContext, useContext, useEffect, useState } from 'react'
export const Ctx = createContext(null)
export const useC = () => useContext(Ctx)

export const ago = d => {
  if (!d) return 'never'
  const s = Math.max(0, (Date.now() - new Date(d)) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return Math.floor(s / 60) + ' min ago'
  if (s < 86400) return Math.floor(s / 3600) + ' h ago'
  return Math.floor(s / 86400) + ' d ago'
}

export function Fp({ v }) {
  const cells = (v || '').match(/../g) || []
  return <span className="fp" title={'fingerprint ' + v}>{cells.slice(0, 6).map((c, i) => <i key={i} style={{ background: `hsl(${parseInt(c, 16) * 1.4} 62% 58%)` }} />)}<code>{(v || '').slice(0, 8)}</code></span>
}

export function Modal({ title, onClose, children, wide }) {
  useEffect(() => { const f = e => e.key === 'Escape' && onClose(); addEventListener('keydown', f); return () => removeEventListener('keydown', f) }, [])
  return <div className="scrim" onMouseDown={e => e.target === e.currentTarget && onClose()}>
    <div className={'modal' + (wide ? ' wide' : '')} role="dialog" aria-label={title}>
      <header><h3>{title}</h3><button className="x" onClick={onClose} aria-label="Close">×</button></header>
      {children}
    </div></div>
}

export function Copy({ text, label = 'Copy' }) {
  const [d, setD] = useState(false)
  return <button className="btn ghost sm" onClick={() => { navigator.clipboard?.writeText(text); setD(true); setTimeout(() => setD(false), 1400) }}>{d ? 'Copied' : label}</button>
}

export const Badge = ({ kind = 'mute', children }) => <span className={'badge ' + kind}>{children}</span>
export const statusKind = s => ({ confirmed: 'ok', pending: 'warn', failed: 'bad', expired: 'bad' }[s] || 'mute')

export function Empty({ icon = '◇', title, text, action }) {
  return <div className="empty"><div className="ico">{icon}</div><h3>{title}</h3><p>{text}</p>{action}</div>
}

export function Count({ n }) {
  const [v, setV] = useState(0)
  useEffect(() => { let f, t0; const go = t => { t0 ??= t; const p = Math.min(1, (t - t0) / 700); setV(Math.round(n * (1 - Math.pow(1 - p, 3)))); if (p < 1) f = requestAnimationFrame(go) }; f = requestAnimationFrame(go); return () => cancelAnimationFrame(f) }, [n])
  return <>{v}</>
}

export const Field = ({ label, hint, children }) => <label className="field"><span>{label}</span>{children}{hint && <small>{hint}</small>}</label>
