import { useMemo, useState } from 'react'
import { AlertOctagon, AlertTriangle, ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Info, ShieldAlert, X } from 'lucide-react'
import { label } from '../api.js'

export function Card({ title, actions, children, className = '', subtitle }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          <div><h2>{title}</h2>{subtitle && <p className="sub">{subtitle}</p>}</div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

export function Stat({ label: l, value, hint, tone, icon: Icon }) {
  return (
    <div className={`stat ${tone ? `tone-${tone}` : ''}`}>
      <div className="stat-label">{Icon && <Icon size={15} aria-hidden="true" />} {l}</div>
      <div className="stat-value">{value ?? '—'}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  )
}

const SEV_ICON = { critical: AlertOctagon, high: ShieldAlert, medium: AlertTriangle, low: Info }
export function Severity({ level }) {
  if (!level) return <span className="muted">—</span>
  const Icon = SEV_ICON[level] || Info
  return <span className={`sev sev-${level}`}><Icon size={13} aria-hidden="true" />{level}</span>
}

export function Badge({ children, tone = 'neutral', title }) {
  return <span className={`badge badge-${tone}`} title={title}>{children}</span>
}

const STATE_TONE = { active: 'ok', processing: 'info', idle: 'neutral', paused: 'warn', error: 'crit', stopped: 'crit',
  starting: 'neutral', new: 'crit', acknowledged: 'warn', resolved: 'ok', open: 'crit', closed: 'neutral',
  sent: 'ok', pending: 'warn', failed: 'crit', disabled: 'neutral', executed: 'ok', completed: 'ok', processing_job: 'info' }
export function StatusDot({ state }) {
  return <span className={`status status-${STATE_TONE[state] || 'neutral'}`}><i aria-hidden="true" />{label(state)}</span>
}

export function Method({ method }) {
  const tone = method === 'ml' ? 'violet' : method === 'rule+ml' ? 'info' : 'neutral'
  const text = method === 'ml' ? 'ML' : method === 'rule+ml' ? 'Rule + ML' : 'Rule'
  return <Badge tone={tone} title="Detection method">{text}</Badge>
}

export function Traffic({ cls }) {
  if (!cls) return null
  return <Badge tone={cls === 'simulated' ? 'warn' : 'ok'} title="Traffic class">{cls === 'simulated' ? 'SIMULATED' : 'LIVE'}</Badge>
}

export function Empty({ children = 'No data yet.' }) { return <p className="empty">{children}</p> }

export function ErrorNote({ error }) {
  if (!error) return null
  return <p className="error-note" role="alert">{error.message || String(error)}</p>
}

/** Sortable, searchable, paginated table. columns: [{key, label, render?, sort?: fn|false, className?}] */
export function DataTable({ columns, rows, pageSize = 15, searchable = true, onRowClick, rowKey = 'id', empty, dense }) {
  const [q, setQ] = useState('')
  const [sort, setSort] = useState({ key: null, dir: -1 })
  const [page, setPage] = useState(0)
  const filtered = useMemo(() => {
    let r = rows || []
    if (q) {
      const needle = q.toLowerCase()
      r = r.filter((row) => columns.some((c) => String(row[c.key] ?? '').toLowerCase().includes(needle)))
    }
    if (sort.key) {
      const col = columns.find((c) => c.key === sort.key)
      const get = typeof col?.sort === 'function' ? col.sort : (x) => x[sort.key]
      r = [...r].sort((a, b) => { const x = get(a), y = get(b); return (x > y ? 1 : x < y ? -1 : 0) * sort.dir })
    }
    return r
  }, [rows, q, sort, columns])
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize))
  const cur = Math.min(page, pages - 1)
  const slice = filtered.slice(cur * pageSize, cur * pageSize + pageSize)
  return (
    <div className="table-wrap">
      {searchable && (
        <div className="table-tools">
          <label className="sr-only" htmlFor={`f-${columns[0]?.key}`}>Filter rows</label>
          <input id={`f-${columns[0]?.key}`} className="input" placeholder="Filter rows…" value={q} onChange={(e) => { setQ(e.target.value); setPage(0) }} />
          <span className="muted small">{filtered.length.toLocaleString()} rows</span>
        </div>
      )}
      <div className="table-scroll">
        <table className={`table ${dense ? 'dense' : ''}`}>
          <thead><tr>{columns.map((c) => (
            <th key={c.key} className={c.className} aria-sort={sort.key === c.key ? (sort.dir > 0 ? 'ascending' : 'descending') : 'none'}>
              {c.sort === false ? c.label : (
                <button className="th-btn" onClick={() => setSort((s) => ({ key: c.key, dir: s.key === c.key ? -s.dir : -1 }))}>
                  {c.label}{sort.key === c.key && (sort.dir > 0 ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
                </button>)}
            </th>))}</tr></thead>
          <tbody>
            {slice.length === 0 && <tr><td colSpan={columns.length}><Empty>{empty}</Empty></td></tr>}
            {slice.map((row, i) => (
              <tr key={row[rowKey] ?? i} className={onRowClick ? 'clickable' : ''} onClick={onRowClick ? () => onRowClick(row) : undefined}
                  tabIndex={onRowClick ? 0 : undefined} onKeyDown={onRowClick ? (e) => { if (e.key === 'Enter') onRowClick(row) } : undefined}>
                {columns.map((c) => <td key={c.key} className={c.className}>{c.render ? c.render(row) : (row[c.key] ?? '—')}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {pages > 1 && (
        <div className="pager">
          <button className="btn icon" onClick={() => setPage(Math.max(0, cur - 1))} disabled={cur === 0} aria-label="Previous page"><ChevronLeft size={16} /></button>
          <span className="small muted">Page {cur + 1} / {pages}</span>
          <button className="btn icon" onClick={() => setPage(Math.min(pages - 1, cur + 1))} disabled={cur >= pages - 1} aria-label="Next page"><ChevronRight size={16} /></button>
        </div>
      )}
    </div>
  )
}

export function Drawer({ open, onClose, title, children, wide }) {
  if (!open) return null
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className={`drawer ${wide ? 'wide' : ''}`} role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <header className="drawer-head"><h2>{title}</h2><button className="btn icon" onClick={onClose} aria-label="Close"><X size={18} /></button></header>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  )
}

export function RangeSelect({ value, onChange }) {
  const opts = ['15m', '1h', '6h', '24h', '7d', 'all']
  return (
    <div className="seg" role="group" aria-label="Time range">
      {opts.map((o) => <button key={o} className={o === value ? 'on' : ''} aria-pressed={o === value} onClick={() => onChange(o)}>{o}</button>)}
    </div>
  )
}

export function KV({ items }) {
  return <dl className="kv">{items.filter(Boolean).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v ?? '—'}</dd></div>)}</dl>
}
