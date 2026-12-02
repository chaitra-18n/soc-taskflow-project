import { useState } from 'react'
import { api, fmtNum, fmtTs, label } from '../api.js'
import { useLiveQuery } from '../live.jsx'
import { Badge, Card, DataTable, Drawer, ErrorNote, KV, Method, Severity, Stat } from '../components/ui.jsx'
import { BarChart, SERIES } from '../components/charts.jsx'

const ML_LABEL = { brute_force: 'Brute-Force Attack', port_scan: 'Port Scan', web_attack: 'Web Application Attack', dos_flood: 'Traffic Flood / DoS Attempt' }
const agrees = (d) => ML_LABEL[d.ml_class] === d.rule_category

function DetectionDetail({ d }) {
  const probs = Object.entries(d.class_probabilities || {}).sort((a, b) => b[1] - a[1])
  return (
    <div className="stack">
      <KV items={[
        ['Threat category', d.threat_category], ['Rule-based category', d.rule_category], ['ML classification', d.ml_class ? `${label(d.ml_class)} (p=${d.ml_confidence.toFixed(2)})` : 'n/a'],
        ['Anomaly score', `${d.anomaly_score.toFixed(3)} (IF raw ${d.anomaly_raw.toFixed(3)})`], ['Risk score', d.risk_score],
        ['Severity', <Severity key="s" level={d.severity} />], ['Method', <Method key="m" method={d.detection_method} />],
        ['Source IP', d.source_ip], ['Detected', fmtTs(d.ts)], ['Model', d.model_version || '—'],
      ]} />
      <div><h3>Explanation</h3><pre className="explain">{[d.explanation.summary, d.explanation.ml, ...(d.explanation.notes || []), d.explanation.risk_formula].filter(Boolean).join('\n')}</pre></div>
      {probs.length > 0 && <BarChart title="Random Forest class probabilities" labels={probs.map(([k]) => label(k))} data={probs.map(([, v]) => +(v * 100).toFixed(1))} name="Probability %" horizontal height={160} />}
      {d.explanation.top_features?.length > 0 && (
        <div><h3>Strongest feature contributions</h3>
          <DataTable searchable={false} rowKey="feature" rows={d.explanation.top_features} columns={[
            { key: 'description', label: 'Feature' }, { key: 'value', label: 'Value' }, { key: 'benign_median', label: 'Benign median' },
            { key: 'contribution', label: 'Contribution', render: (r) => <span className={r.contribution >= 0 ? 'pos' : 'neg'}>{r.contribution >= 0 ? '+' : ''}{r.contribution}</span> },
          ]} /></div>)}
      <div><h3>Feature vector</h3>
        <div className="feature-grid">{Object.entries(d.features || {}).map(([k, v]) => <div key={k}><span className="muted small">{k}</span><span className="mono">{+v.toFixed(3)}</span></div>)}</div>
      </div>
    </div>
  )
}

export default function Threats() {
  const [sel, setSel] = useState(null)
  const { data, error } = useLiveQuery(() => api('/api/detections?latest=1&limit=500'), ['detection'], [], 2500)
  const models = useLiveQuery(() => api('/api/ml/models'), [], [])
  const items = data?.items || []
  const m = models.data?.metadata
  const rf = m?.metrics?.random_forest
  return (
    <>
      <div className="page-head"><h1>Threat Detection</h1></div>
      <ErrorNote error={error} />
      <div className="stats-grid">
        <Stat label="Evaluated incidents" value={fmtNum(items.length)} />
        <Stat label="Rule + ML (both malicious)" value={fmtNum(items.filter((d) => d.detection_method === 'rule+ml').length)} />
        <Stat label="ML class = rule category" value={fmtNum(items.filter(agrees).length)} hint="exact category agreement" />
        <Stat label="ML-only detections" value={fmtNum(items.filter((d) => d.detection_method === 'ml').length)} />
        <Stat label="Rule-only (ML benign / n.a.)" value={fmtNum(items.filter((d) => d.detection_method === 'rule').length)} />
      </div>
      <Card title="Threat detections" subtitle="Latest evaluation per incident. Rule category and ML classification are shown separately.">
        <DataTable rows={items} onRowClick={setSel} columns={[
          { key: 'ts', label: 'Detected', render: (r) => fmtTs(r.ts) },
          { key: 'threat_category', label: 'Threat category' },
          { key: 'severity', label: 'Severity', render: (r) => <Severity level={r.severity} /> },
          { key: 'source_ip', label: 'Source IP', className: 'mono' },
          { key: 'ml_class', label: 'ML classification', render: (r) => r.ml_class ? <span>{label(r.ml_class)} {(r.ml_confidence * 100).toFixed(0)}% {r.ml_class !== 'benign' && !agrees(r) && <Badge tone="warn" title="ML class differs from the rule-based category">differs</Badge>}</span> : 'n/a' },
          { key: 'anomaly_score', label: 'Anomaly', render: (r) => r.anomaly_score.toFixed(2) },
          { key: 'risk_score', label: 'Risk' },
          { key: 'detection_method', label: 'Method', render: (r) => <Method method={r.detection_method} /> },
          { key: 'explanation', label: 'Explanation', sort: false, render: (r) => <span className="clamp">{r.explanation?.summary}</span> },
        ]} empty="No detections yet." />
      </Card>
      <Card title="Models" subtitle={m?.data_note}>
        {!models.data?.ready ? <p className="banner warn">Models not loaded: {models.data?.error}</p> : (
          <div className="grid-2">
            <KV items={[
              ['Version', m.version], ['Trained', fmtTs(m.trained_at)], ['Classes', m.classes.join(', ')],
              ['Samples', `${fmtNum(m.metrics.n_samples)} windows (${Object.entries(m.metrics.class_counts).map(([k, v]) => `${k} ${v}`).join(', ')})`],
              ['Evaluation', m.metrics.evaluation],
              ['RF held-out accuracy / macro-F1', `${(rf.accuracy * 100).toFixed(1)}% / ${(rf.macro_f1 * 100).toFixed(1)}%`],
              ['IF ROC-AUC (attack vs benign)', m.metrics.isolation_forest.roc_auc_attack_vs_benign?.toFixed(3)],
              ['Feature window', `${m.feature_window_seconds}s`],
            ]} />
            <BarChart title="Feature importance (Random Forest)" horizontal height={300} color={SERIES[6]}
                      labels={m.metrics.feature_importance.slice(0, 12).map((f) => f.feature)} data={m.metrics.feature_importance.slice(0, 12).map((f) => f.importance)} name="Importance" />
          </div>
        )}
        {rf && (
          <div className="table-scroll"><table className="table dense"><caption className="small muted">Held-out confusion matrix (rows = true, columns = predicted)</caption>
            <thead><tr><th />{rf.confusion_matrix.labels.map((l) => <th key={l}>{label(l)}</th>)}</tr></thead>
            <tbody>{rf.confusion_matrix.matrix.map((row, i) => <tr key={i}><th>{label(rf.confusion_matrix.labels[i])}</th>{row.map((v, j) => <td key={j} className={i === j ? 'diag' : v ? 'off' : ''}>{v}</td>)}</tr>)}</tbody>
          </table></div>)}
      </Card>
      <Drawer open={!!sel} onClose={() => setSel(null)} wide title={sel ? `${sel.threat_category} — ${sel.source_ip}` : ''}>
        {sel && <DetectionDetail d={sel} />}
      </Drawer>
    </>
  )
}
