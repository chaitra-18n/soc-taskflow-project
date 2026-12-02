import { useEffect, useState } from 'react'
import { api, fmtTime } from '../api.js'

export default function Admin() {
  const [users, setUsers] = useState([])
  const [error, setError] = useState('')
  const load = () => api('/api/admin/users').then((d) => setUsers(d.users)).catch((e) => setError(e.message))
  useEffect(() => { load() }, [])
  const toggle = async (u) => { await api(`/api/admin/users/${u.id}/toggle`, { method: 'POST' }); load() }
  if (error) return <div className="card"><h1>Admin</h1><p className="err">{error}</p></div>
  return (
    <section className="card">
      <h1>User administration</h1>
      <table className="table">
        <thead><tr><th>User</th><th>Email</th><th>Role</th><th>Joined</th><th>Last login</th><th>Status</th><th /></tr></thead>
        <tbody>{users.map((u) => (
          <tr key={u.id}><td>{u.username}</td><td>{u.email}</td><td>{u.role}</td><td>{fmtTime(u.created_at)}</td><td>{fmtTime(u.last_login_at)}</td>
            <td><span className={`pill ${u.is_active ? 'done' : 'todo'}`}>{u.is_active ? 'active' : 'disabled'}</span></td>
            <td>{u.role !== 'admin' && <button className="btn ghost small" onClick={() => toggle(u)}>{u.is_active ? 'Disable' : 'Enable'}</button>}</td></tr>
        ))}</tbody>
      </table>
    </section>
  )
}
