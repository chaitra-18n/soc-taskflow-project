import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, setCsrf } from '../api.js'
import { useAuth } from '../App.jsx'

function Field({ label, id, error, ...props }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} aria-invalid={!!error} aria-describedby={error ? `${id}-err` : undefined} {...props} />
      {error && <p className="err" id={`${id}-err`} role="alert">{error}</p>}
    </div>
  )
}

export function Login() {
  const { setUser } = useAuth()
  const nav = useNavigate()
  const [form, setForm] = useState({ username: '', password: '' })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      const d = await api('/api/auth/login', { method: 'POST', body: form })
      setCsrf(d.csrf_token); setUser(d.user); nav('/')
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  return (
    <div className="auth">
      <form className="card auth-card" onSubmit={submit} noValidate>
        <div className="brand big"><span className="logo" aria-hidden="true">TF</span> TaskFlow</div>
        <h1>Sign in</h1>
        <Field label="Username" id="username" autoComplete="username" value={form.username}
               onChange={(e) => setForm({ ...form, username: e.target.value })} required />
        <Field label="Password" id="password" type="password" autoComplete="current-password" value={form.password}
               onChange={(e) => setForm({ ...form, password: e.target.value })} required />
        {error && <p className="err" role="alert">{error}</p>}
        <button className="btn primary block" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
        <p className="muted small">No account? <Link to="/register">Create one</Link></p>
      </form>
    </div>
  )
}

export function Register() {
  const nav = useNavigate()
  const [form, setForm] = useState({ username: '', email: '', full_name: '', password: '' })
  const [error, setError] = useState({})
  const [busy, setBusy] = useState(false)
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value })
  const submit = async (e) => {
    e.preventDefault()
    setBusy(true); setError({})
    try {
      await api('/api/auth/register', { method: 'POST', body: form })
      nav('/login', { state: { registered: true } })
    } catch (err) { setError({ [err.field || 'form']: err.message }) } finally { setBusy(false) }
  }
  return (
    <div className="auth">
      <form className="card auth-card" onSubmit={submit} noValidate>
        <div className="brand big"><span className="logo" aria-hidden="true">TF</span> TaskFlow</div>
        <h1>Create account</h1>
        <Field label="Username" id="r-username" value={form.username} onChange={set('username')} error={error.username}
               autoComplete="username" />
        <p className="hint">3–32 characters: letters, digits, . _ -</p>
        <Field label="Email" id="r-email" type="email" value={form.email} onChange={set('email')} error={error.email}
               autoComplete="email" />
        <Field label="Full name (optional)" id="r-name" value={form.full_name} onChange={set('full_name')} />
        <Field label="Password" id="r-password" type="password" value={form.password} onChange={set('password')}
               error={error.password} autoComplete="new-password" />
        <p className="hint">At least 8 characters with letters and digits.</p>
        {error.form && <p className="err" role="alert">{error.form}</p>}
        <button className="btn primary block" disabled={busy}>{busy ? 'Creating…' : 'Create account'}</button>
        <p className="muted small">Already registered? <Link to="/login">Sign in</Link></p>
      </form>
    </div>
  )
}
