let csrf = null
export const setCsrf = (t) => { if (t) csrf = t }

export async function api(path, { method = 'GET', body, form } = {}) {
  const headers = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET') {
    if (!csrf) { const r = await fetch('/api/auth/csrf'); csrf = (await r.json()).csrf_token }
    headers['X-CSRF-Token'] = csrf
  }
  const r = await fetch(path, { method, headers, credentials: 'same-origin',
    body: form ?? (body !== undefined ? JSON.stringify(body) : undefined) })
  let data = {}
  try { data = await r.json() } catch { /* no body */ }
  if (data.csrf_token) csrf = data.csrf_token
  if (r.status === 401 && !path.startsWith('/api/auth')) window.dispatchEvent(new Event('soc:unauthorized'))
  if (!r.ok) { const e = new Error(data.error || `HTTP ${r.status}`); e.status = r.status; e.data = data; throw e }
  return data
}

export const fmtTs = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { hour12: false }) : '—')
export const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString([], { hour12: false }) : '—')
export const fmtNum = (n) => (n == null ? '—' : Number(n).toLocaleString())
export function ago(ts) {
  if (!ts) return '—'
  const s = Math.max(0, Date.now() / 1000 - ts)
  if (s < 60) return `${Math.floor(s)}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}
export const label = (s) => (s || '').replaceAll('_', ' ')
