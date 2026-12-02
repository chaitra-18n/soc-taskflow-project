import { useRef, useState } from 'react'
import { UploadCloud } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { api, fmtNum, fmtTs } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Card, DataTable, ErrorNote, StatusDot } from '../components/ui.jsx'

export default function Ingest() {
  const nav = useNavigate()
  const fileRef = useRef(null)
  const [logType, setLogType] = useState('auto')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [msg, setMsg] = useState(null)
  const jobs = useLiveQuery(() => api('/api/ingest/jobs'), ['incident', 'security_event', 'app_logs', 'network_logs'], [], 2000)
  const upload = async (e) => {
    e.preventDefault(); setErr(null); setMsg(null)
    const f = fileRef.current?.files?.[0]
    if (!f) { setErr(new Error('Choose a CSV, JSON, JSONL or TXT file first.')); return }
    const form = new FormData(); form.append('file', f); form.append('log_type', logType)
    setBusy(true)
    try { const d = await api('/api/ingest/upload', { method: 'POST', form }); setMsg(`Upload #${d.job_id} accepted — processing through the agent pipeline.`); jobs.reload() }
    catch (ex) { setErr(ex) } finally { setBusy(false) }
  }
  return (
    <>
      <div className="page-head"><h1>Log Upload & Offline Analysis</h1></div>
      <div className="grid-2">
        <Card title="Upload logs" subtitle="Uploaded records are processed by the same five agents as live traffic, isolated by origin (upload:N).">
          <form onSubmit={upload} className="stack">
            <label htmlFor="file">Log file</label>
            <input id="file" ref={fileRef} type="file" className="input" accept=".csv,.json,.jsonl,.ndjson,.txt,.log" />
            <label htmlFor="lt">Log type</label>
            <select id="lt" className="input" value={logType} onChange={(e) => setLogType(e.target.value)}>
              <option value="auto">Auto-detect</option><option value="app">Application logs</option><option value="network">Network logs</option>
            </select>
            <ErrorNote error={err} />
            {msg && <p className="banner ok" role="status">{msg}</p>}
            <button className="btn primary" disabled={busy}><UploadCloud size={16} aria-hidden="true" /> {busy ? 'Uploading…' : 'Upload & analyse'}</button>
          </form>
        </Card>
        <Card title="Supported formats">
          <ul className="plain small">
            <li><strong>JSON / JSONL</strong> — application events (<code>event_type, source_ip, timestamp, endpoint, username, status_code</code>) or network flows (<code>src_ip, dst_ip, src_port, dst_port, protocol, status, bytes, duration</code>).</li>
            <li><strong>CSV</strong> — header row with the same field names (network vs application detected from headers).</li>
            <li><strong>TXT / LOG</strong> — Apache/Nginx combined access logs, key=value firewall lines, or JSON lines.</li>
            <li>Sample files: <code>datasets/samples/</code>.</li>
          </ul>
        </Card>
      </div>
      <Card title="Upload history">
        <DataTable rows={jobs.data?.items || []} onRowClick={(r) => nav(`/correlation`)} columns={[
          { key: 'id', label: '#' }, { key: 'filename', label: 'File' }, { key: 'file_type', label: 'Type' },
          { key: 'status', label: 'Status', render: (r) => <StatusDot state={r.status === 'processing' ? 'processing' : r.status} /> },
          { key: 'app_records', label: 'App records', render: (r) => fmtNum(r.app_records) },
          { key: 'network_records', label: 'Network records', render: (r) => fmtNum(r.network_records) },
          { key: 'skipped', label: 'Skipped' }, { key: 'security_events', label: 'Security events' }, { key: 'incidents', label: 'Incidents' },
          { key: 'created_at', label: 'Uploaded', render: (r) => fmtTs(r.created_at) }, { key: 'message', label: 'Result' },
        ]} empty="No uploads yet." />
      </Card>
    </>
  )
}
