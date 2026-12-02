import { Pause, Play } from 'lucide-react'
import { api, ago, fmtNum, fmtTs } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Card, ErrorNote, KV, StatusDot } from '../components/ui.jsx'
import { Sparkline } from '../components/charts.jsx'

const ROLE = {
  network_agent: 'Analyses network flows: port scans, connection bursts, refused/half-open connections, volume.',
  application_agent: 'Analyses application logs: failed logins, credential stuffing, unauthorized access, attack signatures, request rates.',
  correlation_agent: 'Joins network + application events by source IP and time window into incidents; detects campaigns.',
  threat_detection_agent: 'Random Forest classification + Isolation Forest anomaly scoring; ML-only sweep of active sources.',
  alert_response_agent: 'Creates de-duplicated alerts, queues n8n notifications, executes admin-approved responses.',
}

export default function Agents({ user }) {
  const { data, error, reload } = useLiveQuery(() => api('/api/agents'), ['agent_status'], [], 2000)
  const control = async (name, action) => { await api(`/api/agents/${name}/${action}`, { method: 'POST' }); reload() }
  return (
    <>
      <div className="page-head"><h1>Agent Monitoring</h1></div>
      <ErrorNote error={error} />
      <div className="agent-grid">
        {(data?.agents || []).map((a) => (
          <Card key={a.name} title={a.display_name} actions={<StatusDot state={a.state} />}>
            <p className="small muted">{ROLE[a.name]}</p>
            <KV items={[
              ['Processed', fmtNum(a.processed)], ['Emitted', fmtNum(a.emitted)], ['Errors', fmtNum(a.errors)],
              ['Queue depth', a.queue_depth], ['Started', ago(a.started_at)], ['Thread alive', a.alive ? 'yes' : 'no'],
            ]} />
            {a.last_error && <p className="error-note small">Last error: {a.last_error}</p>}
            <div className="spark-row"><span className="small muted">Messages / 5s (30 min)</span><Sparkline values={a.history.map((h) => h.processed)} /></div>
            {user.role === 'admin' && (
              <button className="btn" onClick={() => control(a.name, a.paused ? 'resume' : 'pause')}>
                {a.paused ? <><Play size={15} aria-hidden="true" /> Resume</> : <><Pause size={15} aria-hidden="true" /> Pause</>}
              </button>
            )}
          </Card>
        ))}
      </div>
      {data && (
        <div className="grid-2">
          <Card title="Collectors">
            <KV items={[
              ['Network mode', data.collectors.capture_mode], ['Note', data.collectors.capture_note],
              ['App log file', data.collectors.app_collector?.path], ['App collector status', data.collectors.app_collector?.status],
              ['App lines read', fmtNum(data.collectors.app_collector?.lines_read)],
              ['Packets seen', fmtNum(data.collectors.network_collector?.packets_seen)],
              ['Flows emitted', fmtNum(data.collectors.network_collector?.flows_emitted ?? data.collectors.network_collector?.lines_read)],
              data.collectors.network_collector?.scapy_error && ['Scapy error', data.collectors.network_collector.scapy_error],
            ]} />
          </Card>
          <Card title="ML models & notifier">
            <KV items={[
              ['Models', data.models.ready ? `loaded (${data.models.version})` : `not loaded — ${data.models.error}`],
              ['ML sweeps run', fmtNum(data.models.sweeps)],
              ['n8n notifier', data.notifier.alive ? 'running' : 'stopped'],
              ['Last n8n result', data.notifier.last_result?.ts ? `${data.notifier.last_result.ok ? 'OK' : 'FAILED'} — ${data.notifier.last_result.message} (${fmtTs(data.notifier.last_result.ts)})` : data.notifier.last_result?.message],
            ]} />
          </Card>
        </div>
      )}
    </>
  )
}
