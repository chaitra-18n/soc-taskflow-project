import { useEffect, useState } from 'react'
import { Pencil, Plus, Search, Trash2 } from 'lucide-react'
import { api, fmtTime } from '../api.js'

const empty = { title: '', body: '', priority: 'normal', status: 'todo' }

export default function Tasks() {
  const [notes, setNotes] = useState([])
  const [form, setForm] = useState(empty)
  const [editing, setEditing] = useState(null)
  const [q, setQ] = useState('')
  const [results, setResults] = useState(null)
  const [error, setError] = useState('')
  const load = () => api('/api/notes').then((d) => setNotes(d.notes)).catch((e) => setError(e.message))
  useEffect(() => { load() }, [])

  const save = async (e) => {
    e.preventDefault(); setError('')
    try {
      if (editing) await api(`/api/notes/${editing}`, { method: 'PUT', body: form })
      else await api('/api/notes', { method: 'POST', body: form })
      setForm(empty); setEditing(null); load()
    } catch (err) { setError(err.message) }
  }
  const remove = async (id) => { if (window.confirm('Delete this task?')) { await api(`/api/notes/${id}`, { method: 'DELETE' }); load() } }
  const setStatus = async (n, status) => { await api(`/api/notes/${n.id}`, { method: 'PUT', body: { status } }); load() }
  const search = async (e) => {
    e.preventDefault()
    try { setResults((await api(`/api/search?q=${encodeURIComponent(q)}`)).results) } catch (err) { setError(err.message) }
  }
  const list = results ?? notes
  return (
    <>
      <h1>Tasks</h1>
      <div className="grid2">
        <form className="card" onSubmit={save}>
          <h2>{editing ? 'Edit task' : 'New task'}</h2>
          <div className="field"><label htmlFor="t-title">Title</label>
            <input id="t-title" value={form.title} maxLength={120} onChange={(e) => setForm({ ...form, title: e.target.value })} required /></div>
          <div className="field"><label htmlFor="t-body">Details</label>
            <textarea id="t-body" rows={4} maxLength={5000} value={form.body} onChange={(e) => setForm({ ...form, body: e.target.value })} /></div>
          <div className="row">
            <div className="field"><label htmlFor="t-pri">Priority</label>
              <select id="t-pri" value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })}>
                <option value="low">Low</option><option value="normal">Normal</option><option value="high">High</option></select></div>
            <div className="field"><label htmlFor="t-status">Status</label>
              <select id="t-status" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
                <option value="todo">To do</option><option value="doing">In progress</option><option value="done">Done</option></select></div>
          </div>
          {error && <p className="err" role="alert">{error}</p>}
          <div className="row">
            <button className="btn primary"><Plus size={16} aria-hidden="true" /> {editing ? 'Save changes' : 'Add task'}</button>
            {editing && <button type="button" className="btn ghost" onClick={() => { setEditing(null); setForm(empty) }}>Cancel</button>}
          </div>
        </form>
        <div className="card">
          <form className="row" onSubmit={search} role="search">
            <label htmlFor="t-q" className="sr-only">Search tasks</label>
            <input id="t-q" placeholder="Search tasks" value={q} onChange={(e) => setQ(e.target.value)} />
            <button className="btn"><Search size={16} aria-hidden="true" /> Search</button>
            {results && <button type="button" className="btn ghost" onClick={() => { setResults(null); setQ('') }}>Clear</button>}
          </form>
          {list.length === 0 ? <p className="muted">No tasks found.</p> : (
            <ul className="tasks">
              {list.map((n) => (
                <li key={n.id} className={`task pri-${n.priority}`}>
                  <div>
                    <strong>{n.title}</strong> <span className={`pill ${n.status}`}>{n.status}</span>
                    {n.body && <p className="muted small">{n.body}</p>}
                    <p className="muted small">Updated {fmtTime(n.updated_at)}</p>
                  </div>
                  <div className="task-actions">
                    {n.status !== 'done' && <button className="btn small" onClick={() => setStatus(n, n.status === 'todo' ? 'doing' : 'done')}>
                      {n.status === 'todo' ? 'Start' : 'Complete'}</button>}
                    <button className="btn ghost small" aria-label={`Edit ${n.title}`} onClick={() => { setEditing(n.id); setForm({ title: n.title, body: n.body, priority: n.priority, status: n.status }) }}><Pencil size={15} /></button>
                    <button className="btn ghost small" aria-label={`Delete ${n.title}`} onClick={() => remove(n.id)}><Trash2 size={15} /></button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </>
  )
}
