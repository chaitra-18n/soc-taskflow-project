import { useEffect, useState } from 'react'
import { api, fmtTime } from '../api.js'

const blank = { subject: '', category: 'bug', message: '' }

export default function Support() {
  const [form, setForm] = useState(blank)
  const [tickets, setTickets] = useState([])
  const [msg, setMsg] = useState({})
  const load = () => api('/api/support').then((d) => setTickets(d.tickets))
  useEffect(() => { load() }, [])
  const submit = async (e) => {
    e.preventDefault()
    try { await api('/api/support', { method: 'POST', body: form }); setForm(blank); setMsg({ ok: 'Ticket submitted — we will reply by email.' }); load() }
    catch (err) { setMsg({ err: err.message, field: err.field }) }
  }
  return (
    <>
      <h1>Support</h1>
      <div className="grid2">
        <form className="card" onSubmit={submit}>
          <h2>Contact support</h2>
          <div className="field"><label htmlFor="s-sub">Subject</label><input id="s-sub" maxLength={120} value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} /></div>
          <div className="field"><label htmlFor="s-cat">Category</label>
            <select id="s-cat" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })}>
              <option value="bug">Bug</option><option value="billing">Billing</option><option value="account">Account</option>
              <option value="feature">Feature request</option><option value="other">Other</option></select></div>
          <div className="field"><label htmlFor="s-msg">Message</label><textarea id="s-msg" rows={6} maxLength={4000} value={form.message} onChange={(e) => setForm({ ...form, message: e.target.value })} /></div>
          <p className="hint">10–4000 characters.</p>
          {msg.ok && <p className="ok" role="status">{msg.ok}</p>}
          {msg.err && <p className="err" role="alert">{msg.err}</p>}
          <button className="btn primary">Submit ticket</button>
        </form>
        <div className="card">
          <h2>Your tickets</h2>
          {tickets.length === 0 ? <p className="muted">No tickets yet.</p> : (
            <ul className="tasks">{tickets.map((t) => (
              <li key={t.id} className="task"><div><strong>{t.subject}</strong> <span className="pill todo">{t.category}</span>
                <p className="muted small">{fmtTime(t.created_at)}</p></div></li>
            ))}</ul>
          )}
        </div>
      </div>
    </>
  )
}
