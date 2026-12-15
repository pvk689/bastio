import { useEffect, useRef, useState } from 'react'
import { Check, RefreshCw, ShieldCheck } from 'lucide-react'
import { api, setSession } from '../api'
import { Button } from '../components'
import { Alert } from '../components/arc/alert/alert'
import { ThemeSwitch } from '../components/arc/theme-switch/theme-switch'
import { errorMessage } from '../utils'

// The control plane starts the Google authorization-code flow (state, PKCE and
// nonce live server-side). It is same-origin: the UI is served by bastiod.
const GOOGLE_START = '/auth/google/start?context=ui'

// The standard multicolor Google mark; kept inline so the UI has no external
// assets and works behind the CSP (default-src 'self').
function GoogleMark() {
  return (
    <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true" focusable="false">
      <path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.5 6.1 29.5 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.3-.4-3.5z" />
      <path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.5 6.1 29.5 4 24 4 16.3 4 9.7 8.3 6.3 14.7z" />
      <path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-7.9l-6.5 5C9.5 39.6 16.2 44 24 44z" />
      <path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C36.9 39.2 44 34 44 24c0-1.3-.1-2.3-.4-3.5z" />
    </svg>
  )
}

// Turns the API's error codes into copy an operator can act on. The server
// deliberately returns the same `invalid_grant` for unknown, expired and
// already-redeemed codes.
function loginErrorMessage(err) {
  switch (err?.code) {
    case 'invalid_grant':
      return 'This sign-in link is invalid, expired or was already used. Sign in with Google again.'
    case 'admin_forbidden':
      return 'This Google account is not an administrator. Ask the operator to add it to BASTIO_ADMIN_EMAILS.'
    case 'user_disabled':
      return 'This account is disabled. Ask an administrator to enable it, then sign in again.'
    case 'network_error':
      return 'Cannot reach the control plane. Check your connection and sign in again.'
    default:
      return errorMessage(err)
  }
}

export default function Login({ loginCode = '', onLogin, theme = 'dark', onThemeChange = () => {} }) {
  const [state, setState] = useState({ phase: loginCode ? 'exchanging' : 'idle' })
  const started = useRef(false)

  // The Google callback lands on /ui/?login_code=...; redeeming it here keeps
  // the flow to one tab. A React StrictMode double effect must not burn the
  // one-time code twice, hence the ref guard (the first request owns the code).
  useEffect(() => {
    if (!loginCode || started.current) return
    started.current = true
    ;(async () => {
      try {
        const identity = await api.login(loginCode)
        if (!identity?.access_token) {
          throw new Error('The control plane did not return an admin token.')
        }
        setSession(identity.access_token, identity)
        onLogin(identity)
      } catch (err) {
        setState({ phase: 'error', error: err })
      }
    })()
  }, [loginCode, onLogin])

  const start = () => {
    setState({ phase: 'redirecting' })
    window.location.assign(GOOGLE_START)
  }

  const busyPhase = state.phase === 'redirecting' || state.phase === 'exchanging'

  return (
    <div className="login-page">
      <div className="login-topbar">
        <ThemeSwitch theme={theme} iconOnly onThemeChange={onThemeChange} />
      </div>

      <section className="login-hero" aria-labelledby="login-title">
        <div className="login-hero-inner">
          <div className="login-brand">
            <span className="brand-icon"><ShieldCheck size={24} strokeWidth={1.75} aria-hidden="true" /></span>
            <span>Bastio</span>
          </div>
          <h1 id="login-title">Bastio Admin Console</h1>
          <p className="login-lead">Manage users, groups, access policy and gateways.</p>
          <ul className="login-points">
            <li><Check size={16} strokeWidth={1.75} aria-hidden="true" /> Policy-based access with default deny</li>
            <li><Check size={16} strokeWidth={1.75} aria-hidden="true" /> Live sessions and one-click revocation</li>
            <li><Check size={16} strokeWidth={1.75} aria-hidden="true" /> Auditable changes to every setting</li>
          </ul>
          <p className="login-hero-foot">
            Google sign-in with a one-time code. The same flow backs <code>bastio login</code>.
          </p>
        </div>
      </section>

      <section className="login-side" aria-label="Sign in">
        <div className="login-card">
          <div className="login-card-head">
            <h2>Sign in</h2>
            <p>Use a Google account listed in <code>BASTIO_ADMIN_EMAILS</code>.</p>
          </div>

          {state.phase === 'error' && (
            <div className="login-alert">
              <Alert tone="danger" title="Sign-in failed" onDismiss={() => setState({ phase: 'idle' })}>
                {loginErrorMessage(state.error)}
              </Alert>
            </div>
          )}

          {state.phase === 'idle' && (
            <>
              <p className="login-copy">
                You will be redirected to Google. After you approve the request this tab
                continues on its own and the one-time code is removed from the address bar.
              </p>
              <Button variant="primary" size="lg" className="login-google" onClick={start}>
                <GoogleMark />
                <span>Sign in with Google</span>
              </Button>
            </>
          )}

          {busyPhase && (
            <Button variant="secondary" size="lg" className="login-google" loading>
              {state.phase === 'exchanging' ? 'Completing sign-in...' : 'Opening Google...'}
            </Button>
          )}

          {state.phase === 'error' && (
            <Button variant="primary" icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={start}>
              Try again
            </Button>
          )}
        </div>
        <p className="login-foot">The admin token is kept in this browser tab only and is never written to disk.</p>
      </section>
    </div>
  )
}
