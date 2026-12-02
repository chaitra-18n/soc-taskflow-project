import { useState } from 'react'
import { RefreshCw, Send } from 'lucide-react'
import { api, fmtTs } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Card, DataTable, ErrorNote, KV, StatusDot } from '../components/ui.jsx'

export default function SettingsPage({ user }) {
  const { data, error, reload } = useLiveQuery(() => api('/api/settings'), ['notification'], [], 2000)
  const blocks = useLiveQuery(() => api('/api/response/actions'), ['response_action'], [])
  const ml = useLiveQuery(() => api('/api/ml/models'), [], [])
  const [test, setTest] = useState(null)
  const [msg, setMsg] = useState(null)
  const runTest = async () => { setTest({ message: 'Sending…' }); try { setTest(await api('/api/settings/n8n/test', { method: 'POST' })) } catch (e) { setTest({ ok: false, message: e.message }) } }
  const retrain = async () => { try { await api('/api/ml/retrain', { method: 'POST' }); setMsg('Retraining started from datasets/training_features.csv.') } catch (e) { setMsg(e.message) } }
  const retry = async (id) => { await api(`/api/notifications/${id}/retry`, { method: 'POST' }); reload() }
  const cfg = data?.config || {}
  return (
    <>
      <div className="page-head"><h1>Settings & Integrations</h1></div>
      <ErrorNote error={error} />
      <div className="grid-2">
        <Card title="n8n notifications" subtitle="Critical alerts are POSTed to the n8n webhook through a retrying outbox. The SOC keeps working if n8n is down.">
          <KV items={[['Enabled', String(cfg.N8N_ENABLED)], ['Webhook URL', <code key="u">{cfg.N8N_WEBHOOK_URL}</code>],
            ['Minimum severity', cfg.N8N_MIN_SEVERITY], ['Timeout', `${cfg.N8N_TIMEOUT}s`],
            ['Outbox', Object.entries(data?.notification_counts || {}).map(([k, v]) => `${k}: ${v}`).join(', ') || 'empty']]} />
          {user.role === 'admin' && <button className="btn" onClick={runTest}><Send size={16} aria-hidden="true" /> Send test notification</button>}
          {test && <p className={`banner ${test.ok ? 'ok' : 'warn'}`} role="status">{test.ok ? 'Delivered: ' : 'Not delivered: '}{test.message}</p>}
        </Card>
        <Card title="Detection thresholds" subtitle="Configured through environment variables (.env); shown read-only.">
          <KV items={Object.entries(cfg).filter(([k]) => !k.startsWith('N8N') && k !== 'TARGET_URL').map(([k, v]) => [k, String(v)])} />
        </Card>
      </div>
      <Card title="Notification outbox">
        <DataTable rows={data?.notifications || []} columns={[
          { key: 'id', label: '#' }, { key: 'alert_id', label: 'Alert' }, { key: 'status', label: 'Status', render: (r) => <StatusDot state={r.status} /> },
          { key: 'attempts', label: 'Attempts' }, { key: 'last_error', label: 'Last error' },
          { key: 'created_at', label: 'Queued', render: (r) => fmtTs(r.created_at) }, { key: 'sent_at', label: 'Sent', render: (r) => fmtTs(r.sent_at) },
          { key: 'retry', label: '', sort: false, render: (r) => user.role === 'admin' && r.status !== 'sent' ? <button className="btn small" onClick={(e) => { e.stopPropagation(); retry(r.id) }}><RefreshCw size={14} aria-hidden="true" /> Retry</button> : null },
        ]} empty="No notifications queued yet." />
      </Card>
      <div className="grid-2">
        <Card title="Approved response actions">
          <DataTable rows={blocks.data?.items || []} columns={[
            { key: 'created_at', label: 'When', render: (r) => fmtTs(r.created_at) }, { key: 'action_type', label: 'Action' },
            { key: 'target', label: 'Target', className: 'mono' }, { key: 'approved_by', label: 'Approved by' },
            { key: 'status', label: 'Status', render: (r) => <StatusDot state={r.status} /> }, { key: 'result', label: 'Result' }]} empty="No response actions approved." />
        </Card>
        <Card title="Machine learning">
          <KV items={[['Loaded', ml.data?.ready ? ml.data.metadata.version : `no — ${ml.data?.error}`], ['Training', ml.data?.training?.running ? 'running…' : ml.data?.training?.last ? (ml.data.training.last.ok ? `last run OK (${fmtTs(ml.data.training.last.ts)})` : ml.data.training.last.error) : 'idle']]} />
          {user.role === 'admin' && <button className="btn" onClick={retrain}><RefreshCw size={16} aria-hidden="true" /> Retrain models</button>}
          {msg && <p className="small muted">{msg}</p>}
        </Card>
      </div>
    </>
  )
}
