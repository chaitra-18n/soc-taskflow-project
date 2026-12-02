import { useState } from 'react'
import { api, fmtNum, label } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Card, ErrorNote, RangeSelect, Stat } from '../components/ui.jsx'
import { BarChart, DonutChart, SERIES, SEV_COLOR, TimeLine } from '../components/charts.jsx'

const secs = (s) => (s == null ? '—' : s < 120 ? `${s.toFixed(0)}s` : `${(s / 60).toFixed(1)} min`)

export default function Analytics() {
  const [range, setRange] = useState('1h')
  const { data: d, error } = useLiveQuery(() => api(`/api/analytics?range=${range}`), ['incident', 'detection', 'alert'], [range], 4000)
  const top = (obj) => Object.entries(obj || {}).sort((a, b) => b[1] - a[1])
  return (
    <>
      <div className="page-head"><h1>Analytics</h1><RangeSelect value={range} onChange={setRange} /></div>
      <ErrorNote error={error} />
      {d && (
        <>
          <div className="stats-grid">
            <Stat label="Incidents" value={fmtNum(d.detection_stats.incidents)} />
            <Stat label="Average risk" value={d.detection_stats.avg_risk} />
            <Stat label="Mean time to acknowledge" value={secs(d.detection_stats.mean_time_to_ack_s)} />
            <Stat label="Mean time to resolve" value={secs(d.detection_stats.mean_time_to_resolve_s)} />
            <Stat label="False positives" value={fmtNum(d.detection_stats.false_positives)} />
          </div>
          <div className="grid-2">
            <Card title="Network events over time"><TimeLine title="Network flows" bucket={d.bucket} series={{ net: d.network_series }} names={{ net: 'Network flows' }} /></Card>
            <Card title="Application events over time"><TimeLine title="Application events" bucket={d.bucket} series={{ app: d.application_series }} names={{ app: 'Application events' }} colors={{ app: SERIES[2] }} /></Card>
            <Card title="Threat distribution"><BarChart title="Incidents by category" horizontal labels={top(d.threat_distribution).map(([k]) => k)} data={top(d.threat_distribution).map(([, v]) => v)} name="Incidents" /></Card>
            <Card title="Severity distribution"><DonutChart title="Incidents by severity" labels={Object.keys(d.severity_distribution)} data={Object.values(d.severity_distribution)} colors={Object.keys(d.severity_distribution).map((k) => SEV_COLOR[k])} /></Card>
            <Card title="Most active source IPs"><BarChart title="Events per source IP" horizontal labels={d.most_active_ips.map((x) => x.ip)} data={d.most_active_ips.map((x) => x.count)} color={SERIES[3]} name="Events" /></Card>
            <Card title="Attack categories"><BarChart title="Security events by detection type" horizontal labels={top(d.attack_categories).map(([k]) => label(k))} data={top(d.attack_categories).map(([, v]) => v)} color={SERIES[1]} name="Events" /></Card>
            <Card title="Detection statistics">
              <BarChart title="Security events by method" labels={Object.keys(d.detection_stats.events_by_method).map((k) => (k === 'ml' ? 'ML' : 'Rule'))} data={Object.values(d.detection_stats.events_by_method)} colors={[SERIES[0], SERIES[6]]} name="Events" height={180} />
              <BarChart title="Threat evaluations by method" labels={Object.keys(d.detection_stats.detections_by_method)} data={Object.values(d.detection_stats.detections_by_method)} colors={[SERIES[0], SERIES[6], SERIES[2]]} name="Detections" height={180} />
            </Card>
            <Card title="ML classification & alert status">
              <BarChart title="Random Forest classes assigned" labels={Object.keys(d.detection_stats.ml_classes).map(label)} data={Object.values(d.detection_stats.ml_classes)} color={SERIES[6]} name="Detections" height={180} />
              <BarChart title="Alerts by status" labels={Object.keys(d.detection_stats.alert_status)} data={Object.values(d.detection_stats.alert_status)} color={SERIES[4]} name="Alerts" height={160} />
            </Card>
          </div>
          <Card title="Security events over time"><TimeLine title="Security events" bucket={d.bucket} series={{ sec: d.security_event_series }} names={{ sec: 'Security events' }} colors={{ sec: SERIES[7] }} /></Card>
        </>
      )}
    </>
  )
}
