import { useState } from 'react'
import { Radar } from 'lucide-react'
import { api, setCsrf } from '../api.js'

export default function Login({ onLogin }) {
  const [f, setF] = useState({ username: '', password: '' })
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr('')
    try { const d = await api('/api/auth/login', { method: 'POST', body: f }); setCsrf(d.csrf_token); onLogin(d.user) }
    catch (ex) { setErr(ex.message) } finally { setBusy(false) }
  }
  return (
    <div className="login">
      <form className="card login-card" onSubmit={submit} noValidate>
        <div className="brand"><Radar size={26} aria-hidden="true" /><div><strong>Sentinel</strong><span>SOC Platform</span></div></div>
        <h1>Analyst sign-in</h1>
        <label htmlFor="u">Username</label>
        <input id="u" className="input" autoComplete="username" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} />
        <label htmlFor="p">Password</label>
        <input id="p" className="input" type="password" autoComplete="current-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
        {err && <p className="error-note" role="alert">{err}</p>}
        <button className="btn primary block" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
        <p className="muted small">Initial credentials are written to <code>soc_platform/instance/initial_credentials.txt</code> on first start.</p>
      </form>
    </div>
  )
}
