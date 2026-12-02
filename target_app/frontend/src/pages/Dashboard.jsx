import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, fmtTime } from '../api.js'

export default function Dashboard() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => { api('/api/dashboard').then(setData).catch((e) => setError(e.message)) }, [])
  if (error) return <p className="err">{error}</p>
  if (!data) return <p className="muted">Loading…</p>
  const s = data.stats
  const tiles = [
    { label: 'To do', value: s.todo }, { label: 'In progress', value: s.doing }, { label: 'Done', value: s.done },
    { label: 'High priority open', value: s.high_priority_open }, { label: 'Support tickets', value: s.tickets },
  ]
  return (
    <>
      <h1>Welcome back, {data.user.full_name || data.user.username}</h1>
      <section className="tiles" aria-label="Task summary">
        {tiles.map((t) => (
          <div className="card tile" key={t.label}><div className="tile-value">{t.value}</div><div className="muted">{t.label}</div></div>
        ))}
      </section>
      <section className="card">
        <div className="card-head"><h2>Recent activity</h2><Link to="/tasks" className="btn ghost">Open tasks</Link></div>
        {data.activity.length === 0 ? <p className="muted">No activity yet — create your first task.</p> : (
          <table className="table">
            <thead><tr><th>When</th><th>Action</th><th>Detail</th><th>IP</th></tr></thead>
            <tbody>{data.activity.map((a) => (
              <tr key={a.id}><td>{fmtTime(a.ts)}</td><td>{a.action.replace('_', ' ')}</td><td>{a.detail}</td><td className="mono">{a.ip}</td></tr>
            ))}</tbody>
          </table>
        )}
      </section>
    </>
  )
}
