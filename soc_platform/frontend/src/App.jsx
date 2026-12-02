import { useEffect, useState } from 'react'
import { NavLink, Navigate, Route, Routes } from 'react-router-dom'
import {
  Activity, BarChart3, Bell, Bot, Crosshair, GitMerge, LayoutDashboard, LogOut, Network, Radar, Settings, Upload,
} from 'lucide-react'
import { api, setCsrf } from './api.js'
import { LiveProvider, useLive } from './live.jsx'
import Login from './pages/Login.jsx'
import Overview from './pages/Overview.jsx'
import Application from './pages/Application.jsx'
import NetworkPage from './pages/Network.jsx'
import Agents from './pages/Agents.jsx'
import Correlation from './pages/Correlation.jsx'
import Threats from './pages/Threats.jsx'
import Alerts from './pages/Alerts.jsx'
import Analytics from './pages/Analytics.jsx'
import Ingest from './pages/Ingest.jsx'
import SettingsPage from './pages/Settings.jsx'

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/application', label: 'Application', icon: Activity },
  { to: '/network', label: 'Network', icon: Network },
  { to: '/agents', label: 'Agents', icon: Bot },
  { to: '/correlation', label: 'Correlation', icon: GitMerge },
  { to: '/threats', label: 'Threat Detection', icon: Crosshair },
  { to: '/alerts', label: 'Alerts', icon: Bell, badge: true },
  { to: '/analytics', label: 'Analytics', icon: BarChart3 },
  { to: '/ingest', label: 'Log Upload', icon: Upload },
  { to: '/settings', label: 'Settings', icon: Settings },
]

function Layout({ user, onLogout, children }) {
  const { connected, stats } = useLive()
  return (
    <div className="layout">
      <a href="#main" className="skip">Skip to content</a>
      <aside className="sidebar" aria-label="Primary">
        <div className="brand"><Radar size={22} aria-hidden="true" /><div><strong>Sentinel</strong><span>SOC Platform</span></div></div>
        <nav>
          {NAV.map(({ to, label, icon: Icon, badge }) => (
            <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
              <Icon size={18} aria-hidden="true" /><span>{label}</span>
              {badge && stats?.open_alerts > 0 && <em className="nav-badge" aria-label={`${stats.open_alerts} open alerts`}>{stats.open_alerts}</em>}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className={`conn ${connected ? 'on' : 'off'}`} role="status"><i aria-hidden="true" />{connected ? 'Live stream connected' : 'Live stream offline'}</div>
          <div className="me"><span>{user.username}</span><span className="muted small">{user.role}</span></div>
          <button className="btn ghost block" onClick={onLogout}><LogOut size={16} aria-hidden="true" /> Sign out</button>
        </div>
      </aside>
      <main id="main" className="main">{children}</main>
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState(undefined)
  useEffect(() => {
    api('/api/auth/me').then((d) => { setCsrf(d.csrf_token); setUser(d.user) }).catch(() => setUser(null))
    const off = () => setUser(null)
    window.addEventListener('soc:unauthorized', off)
    return () => window.removeEventListener('soc:unauthorized', off)
  }, [])
  if (user === undefined) return <div className="boot">Loading…</div>
  if (!user) return <Login onLogin={setUser} />
  const logout = async () => { await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); setUser(null) }
  return (
    <LiveProvider>
      <Layout user={user} onLogout={logout}>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/application" element={<Application />} />
          <Route path="/network" element={<NetworkPage />} />
          <Route path="/agents" element={<Agents user={user} />} />
          <Route path="/correlation" element={<Correlation />} />
          <Route path="/threats" element={<Threats />} />
          <Route path="/alerts" element={<Alerts user={user} />} />
          <Route path="/analytics" element={<Analytics />} />
          <Route path="/ingest" element={<Ingest />} />
          <Route path="/settings" element={<SettingsPage user={user} />} />
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </Layout>
    </LiveProvider>
  )
}
