import { useEffect, useState } from 'react'
import { api, fmtTime } from '../api.js'
import { useAuth } from '../App.jsx'

export default function Profile() {
  const { user, setUser } = useAuth()
  const [form, setForm] = useState({ full_name: user.full_name, email: user.email, bio: user.bio })
  const [pw, setPw] = useState({ current_password: '', new_password: '' })
  const [msg, setMsg] = useState({})
  const [sessions, setSessions] = useState([])
  const loadSessions = () => api('/api/auth/sessions').then((d) => setSessions(d.sessions))
  useEffect(() => { loadSessions() }, [])

  const saveProfile = async (e) => {
    e.preventDefault()
    try { const d = await api('/api/profile', { method: 'PUT', body: form }); setUser(d.user); setMsg({ profile: 'Profile saved.' }) }
    catch (err) { setMsg({ profileErr: err.message }) }
  }
  const changePw = async (e) => {
    e.preventDefault()
    try { await api('/api/profile/password', { method: 'POST', body: pw }); setPw({ current_password: '', new_password: '' }); setMsg({ pw: 'Password changed. Other sessions were signed out.' }); loadSessions() }
    catch (err) { setMsg({ pwErr: err.message }) }
  }
  const revoke = async (id) => { await api(`/api/auth/sessions/${id}`, { method: 'DELETE' }); loadSessions() }

  return (
    <>
      <h1>Profile</h1>
      <div className="grid2">
        <form className="card" onSubmit={saveProfile}>
          <h2>Account details</h2>
          <p className="muted small">Username <strong>{user.username}</strong> · role {user.role} · joined {fmtTime(user.created_at)}</p>
          <div className="field"><label htmlFor="p-name">Full name</label><input id="p-name" maxLength={80} value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} /></div>
          <div className="field"><label htmlFor="p-email">Email</label><input id="p-email" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></div>
          <div className="field"><label htmlFor="p-bio">Bio</label><textarea id="p-bio" rows={3} maxLength={500} value={form.bio} onChange={(e) => setForm({ ...form, bio: e.target.value })} /></div>
          {msg.profile && <p className="ok" role="status">{msg.profile}</p>}
          {msg.profileErr && <p className="err" role="alert">{msg.profileErr}</p>}
          <button className="btn primary">Save profile</button>
        </form>
        <form className="card" onSubmit={changePw}>
          <h2>Change password</h2>
          <div className="field"><label htmlFor="p-cur">Current password</label><input id="p-cur" type="password" autoComplete="current-password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} /></div>
          <div className="field"><label htmlFor="p-new">New password</label><input id="p-new" type="password" autoComplete="new-password" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} /></div>
          <p className="hint">At least 8 characters with letters and digits.</p>
          {msg.pw && <p className="ok" role="status">{msg.pw}</p>}
          {msg.pwErr && <p className="err" role="alert">{msg.pwErr}</p>}
          <button className="btn primary">Update password</button>
        </form>
      </div>
      <section className="card">
        <h2>Active sessions</h2>
        <table className="table">
          <thead><tr><th>IP</th><th>Device</th><th>Started</th><th>Last seen</th><th /></tr></thead>
          <tbody>{sessions.map((s) => (
            <tr key={s.id}><td className="mono">{s.ip}</td><td className="small">{s.user_agent}</td><td>{fmtTime(s.created_at)}</td><td>{fmtTime(s.last_seen)}</td>
              <td>{s.current ? <span className="pill doing">this session</span> : <button className="btn ghost small" onClick={() => revoke(s.id)}>Sign out</button>}</td></tr>
          ))}</tbody>
        </table>
      </section>
    </>
  )
}
