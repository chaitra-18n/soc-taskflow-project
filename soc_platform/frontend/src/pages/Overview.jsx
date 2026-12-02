import { useNavigate } from 'react-router-dom'
import { Activity, AlertOctagon, Bot, Crosshair, Database, Network, ShieldAlert } from 'lucide-react'
import { api, ago, fmtNum, label } from '../api.js'
import { useLive, useLiveQuery } from '../live.jsx'
import { Badge, Card, DataTable, Empty, ErrorNote, Severity, Stat, StatusDot } from '../components/ui.jsx'
import { DonutChart, SEV_COLOR } from '../components/charts.jsx'

export default function Overview() {
  const nav = useNavigate()
  const { feed, stats: pushed } = useLive()
  const { data: fetched, error } = useLiveQuery(() => api('/api/stats/overview'), ['incident', 'alert', 'detection'], [], 2500)
  const d = pushed && fetched && pushed.generated_at > fetched.generated_at ? pushed : fetched
  if (!d) return <><h1>Overview</h1><ErrorNote error={error} /><p className="muted">Loading…</p></>
  const sev = d.severity
  return (
    <>
      <div className="page-head">
        <h1>Security Overview</h1>
        <div className="row">
          <Badge tone={d.capture_mode === 'scapy' ? 'ok' : 'warn'} title={d.capture_note}>Network: {d.capture_mode === 'scapy' ? 'live packet capture' : d.capture_mode}</Badge>
          <Badge tone={d.models_ready ? 'ok' : 'warn'}>ML models {d.models_ready ? 'loaded' : 'not loaded'}</Badge>
        </div>
      </div>
      {d.capture_mode !== 'scapy' && <p className="banner warn">{d.capture_note}</p>}
      <div className="stats-grid cols-5">
        <Stat icon={Network} label="Network events" value={fmtNum(d.total_network_events)} hint={`${d.events_per_second.net.toFixed(2)}/s (5 min)`} />
        <Stat icon={Activity} label="Application events" value={fmtNum(d.total_application_events)} hint={`${d.events_per_second.app.toFixed(2)}/s (5 min)`} />
        <Stat icon={Database} label="Events processed" value={fmtNum(d.total_events_processed)} hint={`${fmtNum(d.total_security_events)} security events`} />
        <Stat icon={Crosshair} label="Threats detected" value={fmtNum(d.total_threats_detected)} hint={`${fmtNum(d.ml_only_events)} ML-only events`} />
        <Stat icon={Bot} label="Active agents" value={`${d.active_agents} / ${d.agents.length}`} hint={`${d.open_alerts} open alerts`} />
      </div>
      <div className="stats-grid cols-4" aria-label="Threats by severity">
        <Stat icon={AlertOctagon} label="Critical" value={sev.critical} tone="critical" />
        <Stat icon={ShieldAlert} label="High" value={sev.high} tone="high" />
        <Stat label="Medium" value={sev.medium} tone="medium" />
        <Stat label="Low" value={sev.low} tone="low" />
      </div>
      <div className="grid-3-1">
        <Card title="Recent security incidents" subtitle="Correlated across network and application layers"
              actions={<button className="btn" onClick={() => nav('/correlation')}>All incidents</button>}>
          <DataTable searchable={false} rows={d.recent_incidents} onRowClick={(r) => nav(`/correlation?id=${r.id}`)} columns={[
            { key: 'effective_severity', label: 'Severity', render: (r) => <Severity level={r.effective_severity} /> },
            { key: 'category', label: 'Incident' },
            { key: 'source_ip', label: 'Source', className: 'mono' },
            { key: 'event_count', label: 'Events', render: (r) => `${r.event_count} (${r.network_event_count}N/${r.app_event_count}A)` },
            { key: 'risk_score', label: 'Risk' },
            { key: 'alert_status', label: 'Alert', render: (r) => (r.alert_status ? <StatusDot state={r.alert_status} /> : '—') },
            { key: 'last_seen', label: 'Last seen', render: (r) => ago(r.last_seen) },
          ]} empty="No incidents yet — generate traffic on the target app." />
        </Card>
        <div className="stack">
          <Card title="Threat severity">
            <DonutChart title="Incidents by severity" labels={['critical', 'high', 'medium', 'low']}
                        data={[sev.critical, sev.high, sev.medium, sev.low]} colors={Object.values(SEV_COLOR)} height={180} />
          </Card>
          <Card title="Agents">
            <ul className="agent-mini">{d.agents.map((a) => (
              <li key={a.name}><span>{a.display_name}</span><StatusDot state={a.state} /></li>))}</ul>
          </Card>
        </div>
      </div>
      <Card title="Live detection stream" subtitle="Security events and alerts pushed over Socket.IO">
        {feed.length === 0 ? <Empty>Waiting for events…</Empty> : (
          <ul className="feed">{feed.slice(0, 15).map((f, i) => {
            const p = f.payload
            return (
              <li key={i}>
                <span className="mono small muted">{new Date(f.at).toLocaleTimeString([], { hour12: false })}</span>
                <Severity level={p.severity} />
                <Badge tone={f.ev === 'alert' ? 'crit' : 'neutral'}>{f.ev === 'alert' ? 'ALERT' : label(p.source_type)}</Badge>
                <span className="mono">{p.source_ip}</span>
                <span className="feed-text">{f.ev === 'alert' ? p.title : p.description}</span>
              </li>
            )
          })}</ul>
        )}
      </Card>
    </>
  )
}
