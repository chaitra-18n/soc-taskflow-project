import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Ban, Check, CheckCheck } from 'lucide-react'
import { api, ago, fmtTs } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Badge, Card, DataTable, Drawer, ErrorNote, KV, Severity, StatusDot } from '../components/ui.jsx'
import { IncidentDetail } from './Correlation.jsx'

function AlertDetail({ id, user, onChanged }) {
  const { data, error, reload } = useLiveQuery(() => api(`/api/alerts/${id}`), ['alert', 'notification', 'response_action'], [id], 1500)
  const [note, setNote] = useState('')
  const [fp, setFp] = useState(false)
  const [msg, setMsg] = useState(null)
  const act = async (path, body) => {
    setMsg(null)
    try { await api(`/api/alerts/${id}/${path}`, { method: 'POST', body }); reload(); onChanged() } catch (e) { setMsg(e.message) }
  }
  if (error) return <ErrorNote error={error} />
  if (!data) return <p className="muted">Loading…</p>
  const a = data.alert
  return (
    <div className="stack">
      <KV items={[
        ['Alert ID', a.alert_key], ['Threat type', a.threat_type], ['Severity', <Severity key="s" level={a.severity} />],
        ['Status', <StatusDot key="st" state={a.status} />], ['Raised', fmtTs(a.ts)], ['Updated', fmtTs(a.updated_at)],
        ['Source IP', <span key="ip" className="mono">{a.source_ip}</span>], ['Related incident', a.incident_key],
        ['Occurrences', a.occurrences], ['Risk score', a.risk_score],
        a.acknowledged_by && ['Acknowledged', `${a.acknowledged_by} · ${fmtTs(a.acknowledged_at)}`],
        a.resolved_by && ['Resolved', `${a.resolved_by} · ${fmtTs(a.resolved_at)}${a.false_positive ? ' · false positive' : ''}`],
        a.resolution_note && ['Resolution note', a.resolution_note],
      ]} />
      <div><h3>Description</h3><pre className="explain">{a.description}</pre></div>
      <div><h3>Recommended actions</h3><ul className="plain">{a.recommended_actions.map((r) => <li key={r}>{r}</li>)}</ul></div>
      {a.status !== 'resolved' && (
        <div className="actions-box">
          <h3>Response</h3>
          <div className="row">
            {a.status === 'new' && <button className="btn" onClick={() => act('acknowledge')}><Check size={16} aria-hidden="true" /> Acknowledge</button>}
          </div>
          <label htmlFor="rn">Resolution note (required)</label>
          <textarea id="rn" className="input" rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="What was found and done" />
          <label className="check"><input type="checkbox" checked={fp} onChange={(e) => setFp(e.target.checked)} /> Mark as false positive</label>
          <button className="btn primary" onClick={() => act('resolve', { note, false_positive: fp })}><CheckCheck size={16} aria-hidden="true" /> Resolve incident</button>
          {user.role === 'admin' && (
            <div className="danger-zone">
              <p className="small muted">Blocking is never automatic. Approving sends an application-layer block for {a.source_ip} to the target app.</p>
              <button className="btn danger" onClick={() => { if (window.confirm(`Approve application-layer block of ${a.source_ip}?`)) act('respond', { action: 'block_ip', confirm: true }) }}>
                <Ban size={16} aria-hidden="true" /> Approve IP block</button>
            </div>
          )}
          {msg && <p className="error-note" role="alert">{msg}</p>}
        </div>
      )}
      {user.role === 'admin' && data.response_actions.some((r) => r.action_type === 'block_ip' && r.status === 'executed') && (
        <button className="btn" onClick={() => act('respond', { action: 'unblock_ip', confirm: true })}>Remove IP block</button>
      )}
      <div><h3>Notifications (n8n)</h3>
        {data.notifications.length === 0 ? <p className="muted small">None — only alerts at the configured n8n severity are sent.</p> :
          <DataTable searchable={false} rows={data.notifications} columns={[
            { key: 'created_at', label: 'Queued', render: (r) => fmtTs(r.created_at) }, { key: 'status', label: 'Status', render: (r) => <StatusDot state={r.status} /> },
            { key: 'attempts', label: 'Attempts' }, { key: 'last_error', label: 'Last error' }, { key: 'sent_at', label: 'Sent', render: (r) => fmtTs(r.sent_at) }]} />}
      </div>
      {data.response_actions.length > 0 && (
        <div><h3>Response actions</h3>
          <DataTable searchable={false} rows={data.response_actions} columns={[
            { key: 'created_at', label: 'When', render: (r) => fmtTs(r.created_at) }, { key: 'action_type', label: 'Action' },
            { key: 'target', label: 'Target', className: 'mono' }, { key: 'approved_by', label: 'Approved by' },
            { key: 'status', label: 'Status', render: (r) => <StatusDot state={r.status} /> }, { key: 'result', label: 'Result' }]} /></div>)}
      <details><summary>Incident evidence</summary><IncidentDetail id={a.incident_id} /></details>
    </div>
  )
}

export default function Alerts({ user }) {
  const [params, setParams] = useSearchParams()
  const [status, setStatus] = useState('new,acknowledged')
  const { data, error, reload } = useLiveQuery(() => api(`/api/alerts?limit=500${status ? `&status=${status}` : ''}`), ['alert'], [status], 1500)
  const selected = params.get('id')
  useEffect(() => { document.title = 'Alerts · Sentinel' }, [])
  const c = data?.counts || {}
  return (
    <>
      <div className="page-head"><h1>Alert Management</h1>
        <div className="seg" role="group" aria-label="Status filter">
          {[['new,acknowledged', `Open (${(c.new || 0) + (c.acknowledged || 0)})`], ['new', `New (${c.new || 0})`],
            ['acknowledged', `Acknowledged (${c.acknowledged || 0})`], ['resolved', `Resolved (${c.resolved || 0})`], ['', 'All']].map(([v, l]) => (
            <button key={v} className={status === v ? 'on' : ''} aria-pressed={status === v} onClick={() => setStatus(v)}>{l}</button>))}
        </div>
      </div>
      <ErrorNote error={error} />
      <Card>
        <DataTable rows={data?.items || []} onRowClick={(r) => setParams({ id: r.id })} columns={[
          { key: 'alert_key', label: 'Alert ID', className: 'mono' },
          { key: 'threat_type', label: 'Threat type' },
          { key: 'severity', label: 'Severity', render: (r) => <Severity level={r.severity} /> },
          { key: 'ts', label: 'Timestamp', render: (r) => fmtTs(r.ts) },
          { key: 'source_ip', label: 'Source', className: 'mono' },
          { key: 'description', label: 'Description', sort: false, render: (r) => <span className="clamp">{r.description.split('\n')[0]}</span> },
          { key: 'status', label: 'Status', render: (r) => <StatusDot state={r.status} /> },
          { key: 'incident_key', label: 'Incident', className: 'mono' },
          { key: 'occurrences', label: 'Occ.', render: (r) => r.occurrences > 1 ? <Badge tone="info">×{r.occurrences}</Badge> : 1 },
          { key: 'updated_at', label: 'Updated', render: (r) => ago(r.updated_at) },
        ]} empty="No alerts match this filter." />
      </Card>
      <Drawer open={!!selected} wide onClose={() => setParams({})} title="Alert detail">
        {selected && <AlertDetail id={selected} user={user} onChanged={reload} />}
      </Drawer>
    </>
  )
}
