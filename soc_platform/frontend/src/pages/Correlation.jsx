import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, ago, fmtNum, fmtTs, label } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Badge, Card, DataTable, Drawer, ErrorNote, KV, Method, RangeSelect, Severity, StatusDot } from '../components/ui.jsx'
import { SEV_COLOR } from '../components/charts.jsx'

export function IncidentDetail({ id }) {
  const { data, error } = useLiveQuery(() => api(`/api/incidents/${id}`), ['incident', 'detection', 'alert'], [id], 2000)
  if (error) return <ErrorNote error={error} />
  if (!data) return <p className="muted">Loading…</p>
  const inc = data.incident
  const det = data.detections[data.detections.length - 1]
  return (
    <div className="stack">
      <KV items={[
        ['Incident', inc.incident_key], ['Category', inc.category], ['Rule severity', <Severity key="s" level={inc.severity} />],
        ['Final severity', <Severity key="f" level={inc.effective_severity} />], ['Source IP', <span key="ip" className="mono">{inc.source_ip}</span>],
        ['Status', <StatusDot key="st" state={inc.status} />], ['First / last seen', `${fmtTs(inc.first_seen)} → ${fmtTs(inc.last_seen)}`],
        ['Evidence', `${inc.event_count} events (${inc.network_event_count} network, ${inc.app_event_count} application)`],
        ['Correlation rule', inc.correlation_rule], ['Risk score', inc.risk_score], ['Origin', inc.origin],
        inc.campaign_id && ['Campaign', `${inc.campaign_id} (${data.campaign_peers.length + 1} sources)`],
      ]} />
      <div>
        <h3>Correlation explanation</h3>
        <pre className="explain">{inc.explanation}</pre>
      </div>
      {det && (
        <div>
          <h3>Threat detection <Method method={det.detection_method} /></h3>
          <pre className="explain">{[det.explanation.summary, det.explanation.ml, ...(det.explanation.notes || [])].filter(Boolean).join('\n')}</pre>
        </div>
      )}
      {(inc.targets?.usernames?.length || inc.targets?.endpoints?.length || inc.targets?.ports?.length) ? (
        <div><h3>Targets</h3><KV items={[
          inc.targets.usernames?.length && ['Accounts', inc.targets.usernames.join(', ')],
          inc.targets.endpoints?.length && ['Endpoints', inc.targets.endpoints.join(', ')],
          inc.targets.ports?.length && ['Ports', inc.targets.ports.join(', ')],
        ]} /></div>) : null}
      <div>
        <h3>Attack timeline</h3>
        <ol className="timeline">{data.timeline.map((t, i) => (
          <li key={i} className={`tl-${t.kind}`}>
            <span className="mono small muted">{fmtTs(t.ts)}</span>
            <div><strong>{label(t.title)}</strong> {t.severity && <Severity level={t.severity} />} {t.method && <Method method={t.method} />}
              <span className="badge badge-neutral">{label(t.source)}</span>
              {t.detail && <p className="small">{t.detail}</p>}</div>
          </li>))}</ol>
      </div>
      <div>
        <h3>Related application events ({data.application_logs.length})</h3>
        <DataTable rows={data.application_logs} dense pageSize={8} searchable={false} columns={[
          { key: 'ts', label: 'Time', render: (r) => fmtTs(r.ts) }, { key: 'event_type', label: 'Event', render: (r) => label(r.event_type) },
          { key: 'username', label: 'User' }, { key: 'endpoint', label: 'Endpoint', className: 'mono' },
          { key: 'status_code', label: 'Status' }, { key: 'description', label: 'Description' }]} />
      </div>
      <div>
        <h3>Related network events ({data.network_logs.length})</h3>
        <DataTable rows={data.network_logs} dense pageSize={8} searchable={false} columns={[
          { key: 'ts', label: 'Time', render: (r) => fmtTs(r.ts) }, { key: 'dst_port', label: 'Dst port' },
          { key: 'protocol', label: 'Proto' }, { key: 'status', label: 'Status', render: (r) => label(r.status) },
          { key: 'packets', label: 'Pkts' }, { key: 'bytes', label: 'Bytes' }, { key: 'tcp_flags', label: 'Flags', className: 'mono' }]} />
      </div>
      {data.campaign_peers.length > 0 && (
        <div><h3>Coordinated sources in campaign</h3>
          <ul className="plain">{data.campaign_peers.map((p) => <li key={p.id} className="mono">{p.source_ip} — {p.incident_key} ({p.category})</li>)}</ul></div>
      )}
    </div>
  )
}

function RelationshipGraph({ graph, onSelect }) {
  const layout = useMemo(() => {
    if (!graph) return null
    const cols = { ip: 40, incident: 250, account: 690, endpoint: 690, ports: 690, campaign: 690 }
    const counters = {}
    const pos = {}
    graph.nodes.forEach((n) => {
      const col = n.kind === 'ip' ? 'ip' : n.kind === 'incident' ? 'incident' : 'target'
      counters[col] = (counters[col] || 0) + 1
      pos[n.id] = { x: cols[n.kind], y: 24 + (counters[col] - 1) * 34, n }
    })
    const h = Math.max(...Object.values(counters), 1) * 34 + 30
    return { pos, h }
  }, [graph])
  if (!graph || !graph.nodes.length) return <p className="empty">No incidents in range.</p>
  const { pos, h } = layout
  const kindColor = { ip: '#3987e5', account: '#c98500', endpoint: '#199e70', ports: '#d55181', campaign: '#9085e9' }
  return (
    <div className="graph-wrap">
      <svg viewBox={`0 0 900 ${h}`} role="img" aria-label="Source IP relationship graph" className="graph">
        {graph.links.map((l, i) => {
          const a = pos[l.source], b = pos[l.target]
          if (!a || !b) return null
          return <path key={i} d={`M${a.x + (a.n.kind === 'ip' ? 110 : 300)},${a.y} C${(a.x + b.x) / 2 + 30},${a.y} ${(a.x + b.x) / 2},${b.y} ${b.x - 6},${b.y}`}
                       className={`edge edge-${l.kind}`} />
        })}
        {Object.values(pos).map(({ x, y, n }) => {
          const color = n.kind === 'incident' ? SEV_COLOR[n.severity] : kindColor[n.kind]
          return (
            <g key={n.id} transform={`translate(${x},${y})`} className={n.kind === 'incident' ? 'node clickable' : 'node'}
               onClick={n.kind === 'incident' ? () => onSelect(n.incident_id) : undefined}>
              <circle r="6" fill={color} />
              <text x="12" y="4">{n.kind === 'incident' ? `${n.label.slice(4, 10)} · ${n.category}`.slice(0, 44) : String(n.label).slice(0, 24)}</text>
              <title>{`${n.kind}: ${n.label}${n.category ? ` — ${n.category}` : ''}`}</title>
            </g>
          )
        })}
      </svg>
      <p className="small muted legend-row">Left: source IPs · middle: incidents (colour = severity, click to open) · right: targeted accounts, endpoints, ports and campaigns.</p>
    </div>
  )
}

export default function Correlation() {
  const [params, setParams] = useSearchParams()
  const [range, setRange] = useState('24h')
  const [status, setStatus] = useState('')
  const selected = params.get('id')
  const { data, error } = useLiveQuery(() => api(`/api/incidents?limit=500${status ? `&status=${status}` : ''}`), ['incident', 'detection', 'alert'], [status], 2500)
  const graph = useLiveQuery(() => api(`/api/correlation/graph?range=${range}`), ['incident'], [range], 4000)
  useEffect(() => { document.title = selected ? `Incident ${selected} · Sentinel` : 'Correlation · Sentinel' }, [selected])
  return (
    <>
      <div className="page-head"><h1>Event Correlation</h1><RangeSelect value={range} onChange={setRange} /></div>
      <ErrorNote error={error} />
      <Card title="Correlated incidents" subtitle="One incident per source and correlation window — duplicates are merged" actions={
        <><label className="sr-only" htmlFor="ist">Status</label>
          <select id="ist" className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option><option value="open">Open</option><option value="closed">Closed</option><option value="resolved">Resolved</option></select></>}>
        <DataTable rows={data?.items || []} onRowClick={(r) => setParams({ id: r.id })} columns={[
          { key: 'effective_severity', label: 'Severity', render: (r) => <Severity level={r.effective_severity} /> },
          { key: 'incident_key', label: 'Incident', className: 'mono' },
          { key: 'category', label: 'Category' },
          { key: 'source_ip', label: 'Source IP', className: 'mono' },
          { key: 'event_types', label: 'Evidence', sort: false, render: (r) => <span className="tags">{r.event_types.map((t) => <Badge key={t}>{label(t)}</Badge>)}</span> },
          { key: 'event_count', label: 'Events', render: (r) => `${r.event_count} (${r.network_event_count}N/${r.app_event_count}A)` },
          { key: 'campaign_id', label: 'Campaign', render: (r) => r.campaign_id ? <Badge tone="violet">{r.campaign_id}</Badge> : '—' },
          { key: 'risk_score', label: 'Risk' },
          { key: 'status', label: 'Status', render: (r) => <StatusDot state={r.status} /> },
          { key: 'last_seen', label: 'Last seen', render: (r) => ago(r.last_seen) },
        ]} empty="No correlated incidents yet." />
      </Card>
      <Card title="Source IP relationships" subtitle={`${fmtNum(graph.data?.nodes?.length)} nodes`}>
        <RelationshipGraph graph={graph.data} onSelect={(id) => setParams({ id })} />
      </Card>
      <Drawer open={!!selected} wide onClose={() => setParams({})} title={`Incident detail`}>
        {selected && <IncidentDetail id={selected} />}
      </Drawer>
    </>
  )
}
