import { useState } from 'react'
import { api, fmtNum, fmtTs, label } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Badge, Card, DataTable, ErrorNote, RangeSelect, Severity, Stat, Traffic } from '../components/ui.jsx'
import { BarChart, SERIES, TimeLine } from '../components/charts.jsx'

const TYPES = ['', 'login_success,login_failed,login_failed_multiple,account_locked', 'suspicious_request',
  'unauthorized_access,blocked_request', 'app_error', 'user_registered,profile_updated,password_changed',
  'session_created,session_expired,session_revoked,logout', 'http_request']
const TYPE_LABEL = ['All except raw requests', 'Authentication', 'Suspicious requests', 'Unauthorized / blocked', 'Errors',
  'Account changes', 'Sessions', 'Raw API requests']
const LEVEL_TONE = { warning: 'warn', error: 'crit', notice: 'info' }

export default function Application() {
  const [range, setRange] = useState('1h')
  const [type, setType] = useState(0)
  const [ip, setIp] = useState('')
  const { data, error } = useLiveQuery(() => api(`/api/application/summary?range=${range}`), ['app_logs', 'security_event'], [range], 3000)
  const qs = new URLSearchParams({ limit: 500 })
  if (TYPES[type]) qs.set('event_type', TYPES[type]); else qs.set('hide_requests', '1')
  if (ip) qs.set('ip', ip)
  const logs = useLiveQuery(() => api(`/api/application/logs?${qs}`), ['app_logs'], [type, ip], 3000)
  const t = data?.totals || {}
  return (
    <>
      <div className="page-head"><h1>Application Monitoring</h1><RangeSelect value={range} onChange={setRange} /></div>
      <ErrorNote error={error} />
      <div className="stats-grid">
        <Stat label="Application activities" value={fmtNum(t.activities)} />
        <Stat label="Login attempts" value={fmtNum(t.login_attempts)} />
        <Stat label="Successful authentication" value={fmtNum(t.login_success)} />
        <Stat label="Failed authentication" value={fmtNum(t.login_failed)} tone={t.login_failed ? 'high' : undefined} />
        <Stat label="API requests" value={fmtNum(t.api_requests)} />
        <Stat label="Suspicious activities" value={fmtNum(t.suspicious)} tone={t.suspicious ? 'critical' : undefined} />
        <Stat label="Application errors" value={fmtNum(t.errors)} tone={t.errors ? 'medium' : undefined} />
        <Stat label="Registrations / profile updates" value={`${fmtNum(t.registrations)} / ${fmtNum(t.profile_updates)}`} />
      </div>
      {data && (
        <div className="grid-2">
          <Card title="Authentication over time">
            <TimeLine title="Login attempts" bucket={data.bucket} series={{ login_success: data.series.login_success, login_failed: data.series.login_failed }}
                      names={{ login_success: 'Successful', login_failed: 'Failed' }} colors={{ login_success: SERIES[2], login_failed: SERIES[1] }} />
          </Card>
          <Card title="API traffic">
            <TimeLine title="API requests vs suspicious" bucket={data.bucket} series={{ api_requests: data.series.api_requests, suspicious: data.series.suspicious }}
                      names={{ api_requests: 'API requests', suspicious: 'Suspicious / denied' }} colors={{ api_requests: SERIES[0], suspicious: SERIES[7] }} />
          </Card>
          <Card title="Failed logins by source IP">
            <BarChart title="Failed logins" horizontal labels={data.failed_by_ip.map((x) => x.ip)} data={data.failed_by_ip.map((x) => x.count)} color={SERIES[1]} name="Failed logins" />
          </Card>
          <Card title="Most requested endpoints">
            <BarChart title="Requests by endpoint" horizontal labels={data.top_endpoints.map((x) => x.endpoint)} data={data.top_endpoints.map((x) => x.count)} name="Requests" />
          </Card>
        </div>
      )}
      <Card title="Suspicious user activities" subtitle="Security events raised by the Application Agent">
        <DataTable rows={data?.suspicious_activities || []} pageSize={8} columns={[
          { key: 'ts', label: 'Time', render: (r) => fmtTs(r.ts) },
          { key: 'severity', label: 'Severity', render: (r) => <Severity level={r.severity} /> },
          { key: 'category', label: 'Detection', render: (r) => label(r.category) },
          { key: 'source_ip', label: 'Source IP', className: 'mono' },
          { key: 'description', label: 'Description' },
        ]} empty="No suspicious application activity in this range." />
      </Card>
      <Card title="Application log stream" actions={
        <div className="row">
          <label className="sr-only" htmlFor="type">Event type</label>
          <select id="type" className="input" value={type} onChange={(e) => setType(+e.target.value)}>
            {TYPE_LABEL.map((l, i) => <option key={l} value={i}>{l}</option>)}</select>
          <label className="sr-only" htmlFor="ipf">Source IP</label>
          <input id="ipf" className="input" placeholder="Source IP" value={ip} onChange={(e) => setIp(e.target.value.trim())} />
        </div>}>
        <DataTable rows={logs.data?.items || []} dense columns={[
          { key: 'ts', label: 'Time', render: (r) => fmtTs(r.ts) },
          { key: 'event_type', label: 'Event', render: (r) => <Badge tone={LEVEL_TONE[r.level] || 'neutral'}>{label(r.event_type)}</Badge> },
          { key: 'source_ip', label: 'Source IP', className: 'mono' },
          { key: 'username', label: 'User' },
          { key: 'endpoint', label: 'Endpoint', className: 'mono' },
          { key: 'status_code', label: 'Status' },
          { key: 'description', label: 'Description' },
          { key: 'origin', label: 'Traffic', render: (r) => (r.origin === 'live' ? <Traffic cls={r.metadata?.traffic_class} /> : <Badge>{r.origin}</Badge>) },
        ]} />
      </Card>
    </>
  )
}
