import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity, ChevronRight, LogOut, Menu, Moon, ScrollText, Search, Server, ShieldCheck, Sun, X,
  Users as UsersIcon, UsersRound,
} from 'lucide-react'
import { clearSession, getIdentity, getToken, takeLoginCodeFromURL } from './api'
import { Button, IconButton, useToast } from './components'
import { Avatar } from './components/arc/avatar/avatar'
import { Badge } from './components/arc/badge/badge'
import { CommandPalette } from './components/arc/command-palette/command-palette'
import { Dialog, DialogContent } from './components/arc/dialog/dialog'
import { DropdownMenu } from './components/arc/dropdown-menu/dropdown-menu'
import { ThemeSwitch } from './components/arc/theme-switch/theme-switch'
import Login from './pages/Login'
import Users from './pages/Users'
import Groups from './pages/Groups'
import Rules from './pages/Rules'
import Sessions from './pages/Sessions'
import Gateways from './pages/Gateways'
import Audit from './pages/Audit'
import Dashboard from './pages/Dashboard'

const THEME_KEY = 'bastio.admin.theme'
const MOBILE_QUERY = '(max-width: 900px)'

const NAV = [
  { key: 'dashboard', label: 'Dashboard', icon: Activity, hint: 'System overview' },
  { key: 'users', label: 'Users', icon: UsersIcon, hint: 'Identities and access' },
  { key: 'groups', label: 'Groups', icon: UsersRound, hint: 'Membership' },
  { key: 'rules', label: 'Policy rules', icon: ShieldCheck, hint: 'Allow and deny rules' },
  { key: 'sessions', label: 'Sessions', icon: Activity, hint: 'Live connections' },
  { key: 'gateways', label: 'Gateways', icon: Server, hint: 'Regions and fleet' },
  { key: 'audit', label: 'Audit log', icon: ScrollText, hint: 'Change history' },
]

const PAGES = {
  dashboard: Dashboard,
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
  return PAGES[key] ? key : 'dashboard'
}

function initialTheme() {
  const attr = document.documentElement.dataset.theme
  return attr === 'light' || attr === 'dark' ? attr : 'dark'
}

function isMobileViewport() {
  try {
    return window.matchMedia(MOBILE_QUERY).matches
  } catch {
    return false
  }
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
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [theme, setTheme] = useState(initialTheme)
  const [isMobile, setIsMobile] = useState(isMobileViewport)
  const sidebarRef = useRef(null)
  const menuButtonRef = useRef(null)

  useEffect(() => {
    if (!window.location.hash) window.location.hash = '#/dashboard'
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

  useEffect(() => {
    if (!token || loginCode) return undefined
    const onKeyDown = (event) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen(true)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [loginCode, token])

  useEffect(() => {
    let query
    try {
      query = window.matchMedia(MOBILE_QUERY)
    } catch {
      return undefined
    }
    const onChange = (event) => {
      setIsMobile(event.matches)
      if (!event.matches) setSidebarOpen(false)
    }
    setIsMobile(query.matches)
    if (query.addEventListener) query.addEventListener('change', onChange)
    else query.addListener?.(onChange)
    return () => {
      if (query.removeEventListener) query.removeEventListener('change', onChange)
      else query.removeListener?.(onChange)
    }
  }, [])

  const closeSidebar = useCallback(() => {
    setSidebarOpen(false)
    if (isMobile) {
      window.requestAnimationFrame(() => menuButtonRef.current?.focus())
    }
  }, [isMobile])

  useEffect(() => {
    if (!token || loginCode || !isMobile || !sidebarOpen) return undefined
    const sidebar = sidebarRef.current
    const focusables = () => {
      if (!sidebar) return []
      return Array.from(sidebar.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'))
        .filter((element) => element.getClientRects().length > 0)
    }
    const initial = focusables()
    if (initial.length) initial[0].focus()
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const onKeyDown = (event) => {
      if (event.key === 'Escape') {
        event.preventDefault()
        closeSidebar()
        return
      }
      if (event.key !== 'Tab') return
      const list = focusables()
      if (!list.length) {
        event.preventDefault()
        return
      }
      const first = list[0]
      const last = list[list.length - 1]
      const current = document.activeElement
      if (!sidebar?.contains(current)) {
        event.preventDefault()
        ;(event.shiftKey ? last : first).focus()
        return
      }
      if (event.shiftKey && current === first) {
        event.preventDefault()
        last.focus()
      } else if (!event.shiftKey && current === last) {
        event.preventDefault()
        first.focus()
      }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      document.body.style.overflow = previousOverflow
    }
  }, [closeSidebar, isMobile, loginCode, sidebarOpen, token])

  const changeTheme = useCallback((next) => {
    document.documentElement.dataset.theme = next
    try {
      window.localStorage.setItem(THEME_KEY, next)
    } catch {
      // Ignore storage write failures; the in-memory theme still applies.
    }
    setTheme(next)
  }, [])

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
    setPaletteOpen(false)
    setSidebarOpen(false)
    window.location.hash = '#/users'
  }, [])

  const paletteItems = useMemo(() => {
    const pages = NAV.map((item) => ({
      id: `nav:${item.key}`,
      label: item.label,
      description: item.hint,
      group: 'Navigate',
      icon: <item.icon size={16} strokeWidth={1.75} />,
      keywords: ['page', 'go to', item.key],
    }))
    const nextTheme = theme === 'dark' ? 'light' : 'dark'
    return [
      ...pages,
      {
        id: 'theme',
        label: nextTheme === 'dark' ? 'Switch to dark mode' : 'Switch to light mode',
        description: 'Change the appearance of the console',
        group: 'Preferences',
        icon: nextTheme === 'dark' ? <Moon size={16} strokeWidth={1.75} /> : <Sun size={16} strokeWidth={1.75} />,
        keywords: ['appearance', 'theme', 'dark', 'light'],
      },
      {
        id: 'logout',
        label: 'Sign out',
        description: 'Sign out of the admin console',
        group: 'Account',
        icon: <LogOut size={16} strokeWidth={1.75} />,
        keywords: ['log out', 'exit'],
      },
    ]
  }, [theme])

  const onPaletteSelect = useCallback((item) => {
    if (item.id.startsWith('nav:')) {
      window.location.hash = `#/${item.id.slice(4)}`
    } else if (item.id === 'theme') {
      changeTheme(theme === 'dark' ? 'light' : 'dark')
    } else if (item.id === 'logout') {
      onLogout()
    }
    setPaletteOpen(false)
  }, [changeTheme, onLogout, theme])

  // An old token in this tab must not hide a fresh login code: the callback
  // redirect wins and the Login page redeems the code.
  if (!token || loginCode) {
    return <Login loginCode={loginCode} onLogin={onLogin} theme={theme} onThemeChange={changeTheme} />
  }

  const Page = PAGES[route] || Dashboard
  const active = NAV.find((n) => n.key === route) || NAV[0]
  const identityName = identity?.email || 'Administrator'

  return (
    <div className="app-shell">
      <button
        type="button"
        className="mobile-scrim"
        aria-label="Close navigation"
        onClick={closeSidebar}
        data-open={sidebarOpen}
        tabIndex={-1}
        aria-hidden={!sidebarOpen}
      />
      <aside
        className="sidebar"
        id="app-sidebar"
        ref={sidebarRef}
        aria-label="Sidebar"
        data-open={sidebarOpen}
        inert={isMobile && !sidebarOpen ? true : undefined}
      >
        <div className="brand">
          <span className="brand-icon"><ShieldCheck size={22} strokeWidth={1.75} aria-hidden="true" /></span>
          <div>
            <strong>Bastio Console</strong>
            <small>Control plane</small>
          </div>
          {isMobile && (
            <IconButton
              className="sidebar-close"
              icon={<X size={18} strokeWidth={1.75} />}
              label="Close navigation"
              onClick={closeSidebar}
            />
          )}
        </div>
        <nav className="sidebar-nav" aria-label="Main navigation">
          {NAV.map((item) => {
            const Glyph = item.icon
            return (
              <a
                key={item.key}
                href={`#/${item.key}`}
                className="nav-link"
                aria-current={item.key === route ? 'page' : undefined}
                onClick={closeSidebar}
              >
                <Glyph size={18} strokeWidth={1.75} aria-hidden="true" />
                <span>{item.label}</span>
              </a>
            )
          })}
        </nav>
        <div className="sidebar-foot">
          <div className="identity">
            <Avatar name={identityName} size="sm" />
            <div className="identity-text">
              <strong>{identityName}</strong>
              <small>{identity?.user_id ? `${String(identity.user_id).slice(0, 12)}...` : 'Signed in'}</small>
            </div>
          </div>
          <Button variant="ghost" size="sm" icon={<LogOut size={16} strokeWidth={1.75} />}
            className="sidebar-signout" onClick={onLogout}>
            Sign out
          </Button>
        </div>
      </aside>

      <div className="main-area" inert={isMobile && sidebarOpen ? true : undefined}>
        <header className="topbar">
          <IconButton
            ref={menuButtonRef}
            className="menu-toggle"
            icon={<Menu size={18} strokeWidth={1.75} />}
            label="Open navigation"
            aria-expanded={sidebarOpen}
            aria-controls="app-sidebar"
            onClick={() => setSidebarOpen((v) => !v)}
          />
          <nav className="breadcrumb" aria-label="Breadcrumb">
            <span className="breadcrumb-root">Console</span>
            <ChevronRight size={14} strokeWidth={1.75} aria-hidden="true" className="breadcrumb-separator" />
            <strong aria-current="page">{active.label}</strong>
          </nav>
          <div className="topbar-right">
            <IconButton
              icon={<Search size={17} strokeWidth={1.75} />}
              label="Open command palette"
              tooltip="Command palette (Ctrl K)"
              variant="secondary"
              onClick={() => setPaletteOpen(true)}
            />
            <ThemeSwitch theme={theme} iconOnly onThemeChange={changeTheme} />
            <span className="topbar-status">
              <Badge tone="success" dot>Connected</Badge>
            </span>
            <DropdownMenu
              label="Account"
              icon={<Avatar name={identityName} size="sm" />}
              items={[
                {
                  label: 'Command palette',
                  icon: <Search size={15} strokeWidth={1.75} />,
                  onSelect: () => setPaletteOpen(true),
                },
                {
                  label: 'Sign out',
                  icon: <LogOut size={15} strokeWidth={1.75} />,
                  destructive: true,
                  separatorBefore: true,
                  onSelect: onLogout,
                },
              ]}
            />
          </div>
        </header>
        <main className="content" id="main-content">
          <Page />
        </main>
        <footer className="app-foot">
          <span>WireGuard control plane</span>
        </footer>
      </div>

      <Dialog open={paletteOpen} onOpenChange={setPaletteOpen}>
        <DialogContent title="Command palette" description="Jump to a page or run an action.">
          <CommandPalette
            items={paletteItems}
            autoFocus
            label="Command palette"
            placeholder="Search pages and actions"
            onSelect={onPaletteSelect}
            onClose={() => setPaletteOpen(false)}
          />
        </DialogContent>
      </Dialog>
    </div>
  )
}
