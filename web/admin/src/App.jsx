import { useCallback, useEffect, useState } from 'react'
import { clearSession, getIdentity, getToken, takeLoginCodeFromURL } from './api'
import { Badge, Button, Icon, useToast } from './components'
import Login from './pages/Login'
import Users from './pages/Users'
import Groups from './pages/Groups'
import Rules from './pages/Rules'
import Sessions from './pages/Sessions'
import Gateways from './pages/Gateways'
import Audit from './pages/Audit'

const NAV = [
  { key: 'users', label: 'Users', icon: 'users', hint: 'Identities & access' },
  { key: 'groups', label: 'Groups', icon: 'groups', hint: 'Membership' },
  { key: 'rules', label: 'Policy rules', icon: 'rules', hint: 'Allow / deny' },
  { key: 'sessions', label: 'Sessions', icon: 'sessions', hint: 'Live connections' },
  { key: 'gateways', label: 'Gateways', icon: 'gateways', hint: 'Regions & fleet' },
  { key: 'audit', label: 'Audit log', icon: 'audit', hint: 'Change history' },
]

const PAGES = {
  users: Users,
  groups: Groups,
  rules: Rules,
  sessions: Sessions,
  gateways: Gateways,
  audit: Audit,
}

function currentRoute() {
  const raw = (window.location.hash || '').replace(/^#\/?/, '')
  const key = raw.split('/')[0]
  return PAGES[key] ? key : 'users'
}

export default function App() {
  const notify = useToast()
  const [token, setToken] = useState(() => getToken())
  const [identity, setIdentity] = useState(() => getIdentity())
  // A `context=ui` Google login redirects to /ui/?login_code=...; read and
  // strip it before the first render so the code never stays in the URL.
  const [loginCode, setLoginCode] = useState(() => takeLoginCodeFromURL())
  const [route, setRoute] = useState(currentRoute)
  const [sidebarOpen, setSidebarOpen] = useState(false)

  useEffect(() => {
    if (!window.location.hash) window.location.hash = '#/users'
    const onHash = () => {
      setRoute(currentRoute())
      setSidebarOpen(false)
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    const onUnauthorized = () => {
      setToken('')
      setIdentity(null)
      notify({ tone: 'error', title: 'Session expired', message: 'Sign in again to continue.' })
    }
    window.addEventListener('bastio:unauthorized', onUnauthorized)
    return () => window.removeEventListener('bastio:unauthorized', onUnauthorized)
  }, [notify])

  const onLogin = useCallback((result) => {
    setLoginCode('')
    setToken(getToken())
    setIdentity(result)
    if (!window.location.hash || window.location.hash === '#/login') {
      window.location.hash = '#/users'
    }
  }, [])

  const onLogout = useCallback(() => {
    clearSession()
    setToken('')
    setIdentity(null)
    window.location.hash = '#/users'
  }, [])

  // An old token in this tab must not hide a fresh login code: the callback
  // redirect wins and the Login page redeems the code.
  if (!token || loginCode) {
    return <Login loginCode={loginCode} onLogin={onLogin} />
  }

  const Page = PAGES[route] || Users
  const active = NAV.find((n) => n.key === route) || NAV[0]

  return (
    <div className="app-shell">
      <button type="button" className="mobile-scrim" aria-label="Close navigation"
        onClick={() => setSidebarOpen(false)} data-open={sidebarOpen} />
      <aside className="sidebar" data-open={sidebarOpen}>
        <div className="brand">
          <span className="brand-mark"><Icon name="shield" size={23} /></span>
          <div>
            <strong>Bastio Console</strong>
            <small>Control plane</small>
          </div>
        </div>
        <nav className="nav" aria-label="Main navigation">
          <p className="nav-label">Manage</p>
          {NAV.map((item) => (
            <a key={item.key} href={`#/${item.key}`}
              className={`nav-link ${item.key === route ? 'is-active' : ''}`}
              aria-current={item.key === route ? 'page' : undefined}>
              <Icon name={item.icon} size={19} />
              <span className="nav-text">
                <span>{item.label}</span>
                <small>{item.hint}</small>
              </span>
            </a>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="identity">
            <span className="avatar">{String(identity?.email || 'A').slice(0, 1).toUpperCase()}</span>
            <div className="identity-text">
              <strong>{identity?.email || 'Administrator'}</strong>
              <small>{identity?.user_id ? `${identity.user_id.slice(0, 12)}…` : 'Signed in'}</small>
            </div>
          </div>
          <Button variant="ghost" size="sm" icon="logout" onClick={onLogout} title="Sign out">
            Sign out
          </Button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <Button className="menu-toggle" variant="ghost" size="sm" icon="menu"
            aria-label="Open navigation" onClick={() => setSidebarOpen((v) => !v)} />
          <div className="breadcrumb">
            <span>Console</span>
            <Icon name="chevron" size={14} />
            <strong>{active.label}</strong>
          </div>
          <div className="topbar-right">
            <Badge tone="success" dot>Connected</Badge>
          </div>
        </header>
        <main className="content">
          <Page />
        </main>
        <footer className="app-foot">
          <span>WireGuard control plane</span>
          <span>Session token is stored in this tab only</span>
        </footer>
      </div>
    </div>
  )
}
