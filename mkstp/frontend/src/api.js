let token = sessionStorage.getItem('mkstp.t') || ''
export const hasToken = () => !!token
export const setToken = t => { token = t; t ? sessionStorage.setItem('mkstp.t', t) : sessionStorage.removeItem('mkstp.t') }
export async function api(path, method = 'GET', body) {
  let r
  try {
    r = await fetch('/api' + path, { method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) }, body: body ? JSON.stringify(body) : undefined })
  } catch { throw Object.assign(new Error('Cannot reach the server. Run ./up and reload.'), { status: 0 }) }
  const j = await r.json().catch(() => ({}))
  if (r.status === 401 && token && !path.startsWith('/protocol')) { setToken(''); location.reload() }
  if (!r.ok) throw Object.assign(new Error(j.error || 'HTTP ' + r.status), { status: r.status })
  return j
}
