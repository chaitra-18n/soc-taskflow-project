// Minimal API client: same-origin cookies + CSRF header on unsafe methods.
let csrf = null

export async function refreshCsrf() {
  const r = await fetch('/api/auth/csrf', { credentials: 'same-origin' })
  csrf = (await r.json()).csrf_token
  return csrf
}

export function setCsrf(token) { if (token) csrf = token }

export async function api(path, { method = 'GET', body } = {}, retried = false) {
  const headers = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET') {
    if (!csrf) await refreshCsrf()
    headers['X-CSRF-Token'] = csrf
  }
  const r = await fetch(path, { method, headers, credentials: 'same-origin', body: body !== undefined ? JSON.stringify(body) : undefined })
  let data = {}
  try { data = await r.json() } catch { /* empty body */ }
  if (data.csrf_token) csrf = data.csrf_token
  if (r.status === 403 && /CSRF/.test(data.error || '') && !retried) {
    await refreshCsrf() // session rotated (login/logout/expiry): fetch a new token and retry once
    return api(path, { method, body }, true)
  }
  if (!r.ok) {
    const err = new Error(data.error || `Request failed (${r.status})`)
    err.status = r.status
    err.field = data.field
    throw err
  }
  return data
}

export const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : '—')
