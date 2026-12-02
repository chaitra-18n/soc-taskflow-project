import { useState } from 'react'
import { api, fmtNum, fmtTs, label } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Badge, Card, DataTable, ErrorNote, KV, RangeSelect, Severity, Stat, Traffic } from '../components/ui.jsx'
import { BarChart, DonutChart, SERIES, TimeLine } from '../components/charts.jsx'

const STATUS_TONE = { completed: 'ok', established: 'info', rejected: 'crit', reset: 'warn', half_open: 'crit' }

export default function NetworkPage() {
  const [range, setRange] = useState('1h')
  const [ip, setIp] = useState('')
  const { data, error } = useLiveQuery(() => api(`/api/network/summary?range=${range}`), ['network_logs', 'security_event'], [range], 3000)
  const logs = useLiveQuery(() => api(`/api/network/logs?limit=500${ip ? `&ip=${encodeURIComponent(ip)}` : ''}`), ['network_logs'], [ip], 3000)
  const cap = data?.capture
  const st = data?.statuses || {}
  const flowCols = [
    { key: 'ts', label: 'Start', render: (r) => fmtTs(r.ts) },
    { key: 'src_ip', label: 'Source', className: 'mono', render: (r) => `${r.src_ip}:${r.src_port ?? ''}` },
    { key: 'dst_ip', label: 'Destination', className: 'mono', render: (r) => `${r.dst_ip ?? '?'}:${r.dst_port ?? ''}` },
    { key: 'protocol', label: 'Proto' },
    { key: 'status', label: 'Status', render: (r) => <Badge tone={STATUS_TONE[r.status]}>{label(r.status)}</Badge> },
    { key: 'packets', label: 'Pkts' },
    { key: 'bytes', label: 'Bytes', render: (r) => fmtNum(r.bytes) },
    { key: 'duration', label: 'Dur (s)' },
    { key: 'tcp_flags', label: 'Flags', className: 'mono small' },
    { key: 'capture_source', label: 'Capture', render: (r) => <span className="row-inline"><Badge tone={r.capture_source === 'scapy' ? 'ok' : r.capture_source === 'telemetry' ? 'warn' : 'neutral'}>{r.capture_source}</Badge><Traffic cls={r.metadata?.traffic_class} /></span> },
  ]
  return (
    <>
      <div className="page-head"><h1>Network Monitoring</h1><RangeSelect value={range} onChange={setRange} /></div>
      <ErrorNote error={error} />
      {cap && (
        <Card title="Collector" className="compact">
          <KV items={[
            ['Mode', cap.capture_mode === 'scapy' ? 'Live packet capture (Scapy)' : cap.capture_mode],
            ['Interface', cap.network_collector?.iface],
            ['Filter', <code key="f" className="small">{cap.network_collector?.bpf || '—'}</code>],
            ['Packets seen', fmtNum(cap.network_collector?.packets_seen)],
            ['Flows emitted', fmtNum(cap.network_collector?.flows_emitted ?? cap.counters?.net_ingested)],
            cap.capture_mode !== 'scapy' && ['Note', cap.capture_note],
          ]} />
        </Card>
      )}
      <div className="stats-grid">
        <Stat label="Network events (flows)" value={fmtNum(data?.total)} />
        <Stat label="Completed" value={fmtNum(st.completed)} />
        <Stat label="Rejected (RST)" value={fmtNum(st.rejected)} tone={st.rejected ? 'high' : undefined} />
        <Stat label="Half-open (SYN only)" value={fmtNum(st.half_open)} tone={st.half_open ? 'critical' : undefined} />
        <Stat label="Reset" value={fmtNum(st.reset)} />
        <Stat label="Detected patterns" value={fmtNum(data?.detected_patterns?.length)} tone={data?.detected_patterns?.length ? 'high' : undefined} />
      </div>
      {data && (
        <div className="grid-2">
          <Card title="Connection frequency">
            <TimeLine title="Connections over time" bucket={data.bucket} series={{ connections: data.series.connections, failed: data.series.failed }}
                      names={{ connections: 'All connections', failed: 'Rejected / half-open / reset' }} colors={{ connections: SERIES[0], failed: SERIES[1] }} />
          </Card>
          <Card title="Protocol distribution">
            <DonutChart title="Protocols" labels={Object.keys(data.protocols)} data={Object.values(data.protocols)} />
          </Card>
          <Card title="Top source IPs">
            <DataTable searchable={false} pageSize={10} rows={data.top_sources} rowKey="ip" columns={[
              { key: 'ip', label: 'Source IP', className: 'mono' },
              { key: 'connections', label: 'Connections', render: (r) => fmtNum(r.connections) },
              { key: 'distinct_ports', label: 'Distinct dst ports' },
              { key: 'bytes', label: 'Bytes', render: (r) => fmtNum(r.bytes) },
            ]} />
          </Card>
          <Card title="Destinations">
            <BarChart title="Top destination ports" labels={data.top_ports.map((p) => String(p.port))} data={data.top_ports.map((p) => p.count)} name="Connections" />
            <p className="small muted">Destination IPs: {data.top_destinations.map((d) => `${d.ip} (${fmtNum(d.count)})`).join(', ') || '—'}</p>
          </Card>
        </div>
      )}
      <Card title="Detected network patterns" subtitle="Security events raised by the Network Agent">
        <DataTable rows={data?.detected_patterns || []} pageSize={8} columns={[
          { key: 'ts', label: 'Time', render: (r) => fmtTs(r.ts) },
          { key: 'severity', label: 'Severity', render: (r) => <Severity level={r.severity} /> },
          { key: 'category', label: 'Pattern', render: (r) => label(r.category) },
          { key: 'source_ip', label: 'Source', className: 'mono' },
          { key: 'description', label: 'Description' },
        ]} empty="No suspicious network patterns in this range." />
      </Card>
      <Card title="Suspicious connections" subtitle="Rejected / half-open / reset flows and flows from flagged sources">
        <DataTable rows={data?.suspicious_connections || []} dense pageSize={10} columns={flowCols} />
      </Card>
      <Card title="Network flow log" actions={<><label className="sr-only" htmlFor="nip">IP filter</label>
        <input id="nip" className="input" placeholder="Filter by IP" value={ip} onChange={(e) => setIp(e.target.value.trim())} /></>}>
        <DataTable rows={logs.data?.items || []} dense columns={flowCols} />
      </Card>
    </>
  )
}
