import { useEffect, useRef, useState } from 'react'
import { DeviceFlowCancelled, startDeviceLogin } from '../api'
import { Alert, Button, Icon, Spinner } from '../components'
import { copyText, errorMessage } from '../utils'

function remaining(expiresIn) {
  const secs = Math.max(0, Number(expiresIn || 0))
  return `${String(Math.floor(secs / 60)).padStart(2, '0')}:${String(secs % 60).padStart(2, '0')}`
}

// verification_uri comes from the server/IdP response; only http(s) targets may
// become a link (a javascript: or data: URI would run in the admin origin).
function safeVerificationUrl(raw) {
  if (!raw) return ''
  const value = String(raw)
  try {
    const url = new URL(value, window.location.origin)
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : ''
  } catch {
    return ''
  }
}

export default function Login({ onLogin }) {
  const [state, setState] = useState({ phase: 'idle' })
  const [secondsLeft, setSecondsLeft] = useState(0)
  const [copied, setCopied] = useState(false)
  const cancelRef = useRef(false)

  useEffect(() => () => { cancelRef.current = true }, [])

  useEffect(() => {
    if (state.phase !== 'polling') return undefined
    const started = Date.now()
    const total = (Number(state.device?.expires_in) || 600) * 1000
    const tick = () => setSecondsLeft(Math.max(0, Math.ceil((total - (Date.now() - started)) / 1000)))
    tick()
    const id = setInterval(tick, 1000)
    return () => clearInterval(id)
  }, [state.phase, state.device])

  const start = async () => {
    cancelRef.current = false
    setCopied(false)
    setState({ phase: 'starting' })
    try {
      const identity = await startDeviceLogin({
        shouldCancel: () => cancelRef.current,
        onState: (next) => setState(next),
      })
      onLogin(identity)
    } catch (err) {
      if (err instanceof DeviceFlowCancelled) {
        setState({ phase: 'idle' })
        return
      }
      setState({ phase: 'error', error: err })
    }
  }

  const cancel = () => {
    cancelRef.current = true
    setState({ phase: 'idle' })
  }

  const device = state.device || {}
  const verifyUrl = safeVerificationUrl(device.verification_uri)
  const polling = state.phase === 'polling' || state.phase === 'starting'

  return (
    <div className="login-page">
      <section className="login-hero">
        <div className="login-hero-inner">
          <div className="login-logo"><Icon name="shield" size={30} /></div>
          <h1>Bastio Admin Console</h1>
          <p>Manage users, groups, access policy and gateways.</p>
          <ul className="login-points">
            <li><Icon name="check" size={16} /> Policy-based access with default deny</li>
            <li><Icon name="check" size={16} /> Live sessions and one-click revocation</li>
            <li><Icon name="check" size={16} /> Auditable changes to every setting</li>
          </ul>
          <p className="login-hero-foot">Uses the same SSO device flow as the <code>bastio</code> CLI.</p>
        </div>
      </section>

      <section className="login-side">
        <div className="login-card">
          <div className="login-card-head">
            <h2>Sign in</h2>
            <p>Approve this device with your identity provider to continue.</p>
          </div>

          {state.phase === 'error' && (
            <Alert tone="error" title="Sign-in failed" onDismiss={() => setState({ phase: 'idle' })}>
              {errorMessage(state.error)}
            </Alert>
          )}

          {state.phase === 'idle' && !state.error && (
            <>
              <p className="login-copy">
                You'll get a short code. Open the verification page, sign in with your
                organization account, and enter the code.
              </p>
              <Button variant="primary" size="lg" icon="shield" className="w-full" onClick={start}>
                Sign in with SSO
              </Button>
            </>
          )}

          {state.phase === 'starting' && (
            <div className="login-status"><Spinner label="Requesting device code" /><span>Requesting a device code…</span></div>
          )}

          {polling && device.device_code && (
            <div className="device-flow">
              <div className="device-step">
                <span className="step-num">1</span>
                <div>
                  <strong>Open the verification page</strong>
                  {verifyUrl ? (
                    <a href={verifyUrl} target="_blank" rel="noopener noreferrer" className="verify-link">
                      {verifyUrl} <Icon name="external" size={14} />
                    </a>
                  ) : (
                    <span className="verify-link">Verification URL unavailable (unsupported scheme)</span>
                  )}
                </div>
              </div>
              <div className="device-step">
                <span className="step-num">2</span>
                <div className="step-code">
                  <strong>Enter this code</strong>
                  <div className="user-code">
                    <code>{device.user_code || '••••-••••'}</code>
                    <Button variant="ghost" size="sm" icon={copied ? 'check' : 'copy'}
                      aria-label="Copy code"
                      onClick={async () => {
                        await copyText(device.user_code || '')
                        setCopied(true)
                        setTimeout(() => setCopied(false), 1800)
                      }} />
                  </div>
                </div>
              </div>
              <div className="device-status">
                {state.phase === 'polling' ? <Spinner label="Waiting for approval" /> : null}
                <span>{state.phase === 'polling' ? 'Waiting for approval…' : 'Requesting a device code…'}</span>
                {secondsLeft > 0 && <span className="countdown">{remaining(secondsLeft)}</span>}
              </div>
              <Button variant="secondary" onClick={cancel}>Cancel</Button>
            </div>
          )}

          {state.phase === 'success' && (
            <div className="login-status"><Spinner label="Signing in" /><span>Signed in. Opening console…</span></div>
          )}

          {state.phase === 'error' && (
            <Button variant="primary" icon="refresh" onClick={start}>Try again</Button>
          )}
        </div>
        <p className="login-foot">The admin token is kept in this browser tab only and is never written to disk.</p>
      </section>
    </div>
  )
}
