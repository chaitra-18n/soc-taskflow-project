import { useState } from 'react'
import {
  ArcElement, BarElement, CategoryScale, Chart as ChartJS, Filler, Legend, LinearScale, LineElement, PointElement,
  TimeScale, Tooltip,
} from 'chart.js'
import { Bar, Doughnut, Line } from 'react-chartjs-2'
import { Table2 } from 'lucide-react'

ChartJS.register(ArcElement, BarElement, CategoryScale, LinearScale, LineElement, PointElement, Filler, Legend, Tooltip, TimeScale)

// Categorical palette (dark mode) — validated with the dataviz palette validator against surface #14181d:
// lightness band, chroma floor, adjacent CVD ΔE ≥ 8.4, contrast ≥ 3:1. Fixed order, never cycled.
export const SERIES = ['#3987e5', '#d95926', '#199e70', '#c98500', '#d55181', '#0ca30c', '#9085e9', '#e66767']
// Reserved status colours for severity (always paired with icon + label).
export const SEV_COLOR = { critical: '#d03b3b', high: '#ec835a', medium: '#fab219', low: '#3987e5' }
const INK2 = '#a6adb8', GRID = '#262c35', AXIS = '#383f4a'

ChartJS.defaults.color = INK2
ChartJS.defaults.font.family = "'IBM Plex Sans', system-ui, sans-serif"
ChartJS.defaults.font.size = 12
ChartJS.defaults.borderColor = GRID
ChartJS.defaults.plugins.tooltip.backgroundColor = '#0b0e12'
ChartJS.defaults.plugins.tooltip.borderColor = '#383f4a'
ChartJS.defaults.plugins.tooltip.borderWidth = 1
ChartJS.defaults.plugins.tooltip.padding = 10
ChartJS.defaults.plugins.legend.labels.boxWidth = 10
ChartJS.defaults.plugins.legend.labels.boxHeight = 10
ChartJS.defaults.animation = false

const timeLabel = (t, bucket) => {
  const d = new Date(t * 1000)
  return bucket >= 86400 ? d.toLocaleDateString() : bucket >= 3600 ? `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${d.getHours()}:00`
    : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })
}

/** Merge several [{t,count}] series onto one time axis (gaps filled with 0). */
export function mergeSeries(seriesMap, bucket) {
  const ts = new Set()
  Object.values(seriesMap).forEach((s) => (s || []).forEach((p) => ts.add(p.t)))
  let times = [...ts].sort((a, b) => a - b)
  if (times.length > 1 && bucket) {
    const full = []
    for (let t = times[0]; t <= times[times.length - 1]; t += bucket) full.push(t)
    if (full.length <= 400) times = full
  }
  const out = {}
  Object.entries(seriesMap).forEach(([k, s]) => {
    const m = new Map((s || []).map((p) => [p.t, p.count]))
    out[k] = times.map((t) => m.get(t) || 0)
  })
  return { labels: times.map((t) => timeLabel(t, bucket)), values: out }
}

function TableView({ labels, datasets }) {
  return (
    <div className="table-scroll chart-table">
      <table className="table dense">
        <thead><tr><th>Label</th>{datasets.map((d) => <th key={d.label}>{d.label}</th>)}</tr></thead>
        <tbody>{labels.map((l, i) => <tr key={l + i}><td>{l}</td>{datasets.map((d) => <td key={d.label}>{d.data[i]}</td>)}</tr>)}</tbody>
      </table>
    </div>
  )
}

function Frame({ title, labels, datasets, children, height = 240 }) {
  const [table, setTable] = useState(false)
  const empty = !labels.length || datasets.every((d) => d.data.every((v) => !v))
  return (
    <figure className="chart">
      <figcaption>
        <span>{title}</span>
        {!empty && <button className="btn icon ghost" onClick={() => setTable(!table)} aria-pressed={table} aria-label={`Show ${title} as table`} title="Table view"><Table2 size={15} /></button>}
      </figcaption>
      {empty ? <p className="empty">No data in this range.</p> : table ? <TableView labels={labels} datasets={datasets} /> :
        <div style={{ height }}>{children}</div>}
    </figure>
  )
}

const axes = (stacked = false) => ({
  x: { stacked, grid: { display: false }, border: { color: AXIS }, ticks: { maxRotation: 0, autoSkipPadding: 18 } },
  y: { stacked, beginAtZero: true, grid: { color: GRID }, border: { display: false }, ticks: { precision: 0 } },
})

export function TimeLine({ title, series, bucket, names, colors, height, area = true }) {
  const { labels, values } = mergeSeries(series, bucket)
  const keys = Object.keys(series)
  const datasets = keys.map((k, i) => ({
    label: names?.[k] || k, data: values[k], borderColor: colors?.[k] || SERIES[i], backgroundColor: (colors?.[k] || SERIES[i]) + '22',
    borderWidth: 2, pointRadius: 0, pointHoverRadius: 4, fill: area && keys.length === 1, tension: 0.25,
  }))
  return (
    <Frame title={title} labels={labels} datasets={datasets} height={height}>
      <Line data={{ labels, datasets }} options={{ maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
        plugins: { legend: { display: keys.length > 1, position: 'top', align: 'end' } }, scales: axes() }} />
    </Frame>
  )
}

export function BarChart({ title, labels, data, color, colors, horizontal, height, name = 'Count' }) {
  const datasets = [{ label: name, data, backgroundColor: colors || color || SERIES[0], borderRadius: 4, borderSkipped: false,
    maxBarThickness: 28, categoryPercentage: 0.8 }]
  return (
    <Frame title={title} labels={labels} datasets={datasets} height={height}>
      <Bar data={{ labels, datasets }} options={{ maintainAspectRatio: false, indexAxis: horizontal ? 'y' : 'x',
        plugins: { legend: { display: false } },
        scales: horizontal ? { x: { ...axes().y, grid: { color: GRID } }, y: { grid: { display: false }, border: { color: AXIS } } } : axes() }} />
    </Frame>
  )
}

export function DonutChart({ title, labels, data, colors, height = 220 }) {
  const datasets = [{ label: title, data, backgroundColor: colors || labels.map((_, i) => SERIES[i % SERIES.length]),
    borderColor: '#14181d', borderWidth: 2 }]
  return (
    <Frame title={title} labels={labels} datasets={datasets} height={height}>
      <Doughnut data={{ labels, datasets }} options={{ maintainAspectRatio: false, cutout: '62%',
        plugins: { legend: { position: 'right', labels: { padding: 12 } } } }} />
    </Frame>
  )
}

export function Sparkline({ values = [], color = SERIES[0] }) {
  if (!values.length) return <span className="muted small">—</span>
  const max = Math.max(...values, 1), w = 120, h = 28
  const pts = values.map((v, i) => `${(i / Math.max(values.length - 1, 1)) * w},${h - (v / max) * (h - 2) - 1}`).join(' ')
  return <svg width={w} height={h} role="img" aria-label="trend"><polyline points={pts} fill="none" stroke={color} strokeWidth="2" /></svg>
}
