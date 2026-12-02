import { createContext, useContext, useEffect, useState } from 'react'
import { NavLink, Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import { CheckSquare, LayoutDashboard, LifeBuoy, LogOut, Shield, User } from 'lucide-react'
import { api, setCsrf } from './api.js'
import { Login, Register } from './pages/Auth.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Tasks from './pages/Tasks.jsx'
import Profile from './pages/Profile.jsx'
import Support from './pages/Support.jsx'
import Admin from './pages/Admin.jsx'

const AuthCtx = createContext(null)
export const useAuth = () => useContext(AuthCtx)

function Shell({ children }) {
  const { user, setUser } = useAuth()
  const nav = useNavigate()
  const logout = async () => {
    try { await api('/api/auth/logout', { method: 'POST' }) } catch { /* session already gone */ }
    setUser(null)
    nav('/login')
  }
  const links = [
    { to: '/', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/tasks', label: 'Tasks', icon: CheckSquare },
    { to: '/support', label: 'Support', icon: LifeBuoy },
    { to: '/profile', label: 'Profile', icon: User },
  ]
  if (user.role === 'admin') links.push({ to: '/admin', label: 'Admin', icon: Shield })
  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand"><span className="logo" aria-hidden="true">TF</span> TaskFlow</div>
        <nav aria-label="Main">
          {links.map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => (isActive ? 'active' : '')}>
              <Icon size={16} aria-hidden="true" /> <span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="who">
          <span>{user.full_name || user.username}</span>
          <button className="btn ghost" onClick={logout}><LogOut size={16} aria-hidden="true" /> Sign out</button>
        </div>
      </header>
      <main className="content">{children}</main>
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState(undefined)
  useEffect(() => {
    api('/api/auth/me').then((d) => { setCsrf(d.csrf_token); setUser(d.user) }).catch(() => setUser(null))
  }, [])
  if (user === undefined) return <div className="center muted">Loading…</div>
  const guard = (el) => (user ? <Shell>{el}</Shell> : <Navigate to="/login" replace />)
  return (
    <AuthCtx.Provider value={{ user, setUser }}>
      <Routes>
        <Route path="/login" element={user ? <Navigate to="/" /> : <Login />} />
        <Route path="/register" element={user ? <Navigate to="/" /> : <Register />} />
        <Route path="/" element={guard(<Dashboard />)} />
        <Route path="/tasks" element={guard(<Tasks />)} />
        <Route path="/support" element={guard(<Support />)} />
        <Route path="/profile" element={guard(<Profile />)} />
        <Route path="/admin" element={guard(<Admin />)} />
        <Route path="*" element={<Navigate to="/" />} />
      </Routes>
    </AuthCtx.Provider>
  )
}
