const TOKEN_KEY = 'bastio.admin.jwt'
const IDENTITY_KEY = 'bastio.admin.identity'

export class ApiError extends Error {
  constructor(status, code, description) {
    super(description || code || `HTTP ${status}`)
    this.name = 'ApiError'
    this.status = status
    this.code = code || 'unknown_error'
    this.description = description || this.message
  }

  get label() {
    return `[${this.code}] ${this.description}`
  }
}

export class DeviceFlowCancelled extends Error {
  constructor() {
    super('Device login cancelled')
    this.name = 'DeviceFlowCancelled'
  }
}

export function getToken() {
  try {
    return sessionStorage.getItem(TOKEN_KEY) || ''
  } catch {
    return ''
  }
}

export function getIdentity() {
  try {
    return JSON.parse(sessionStorage.getItem(IDENTITY_KEY) || 'null')
  } catch {
    return null
  }
}

export function setSession(token, identity) {
  sessionStorage.setItem(TOKEN_KEY, token)
  sessionStorage.setItem(IDENTITY_KEY, JSON.stringify(identity || {}))
}

export function clearSession() {
  sessionStorage.removeItem(TOKEN_KEY)
  sessionStorage.removeItem(IDENTITY_KEY)
}

function needsAdminJWT(path) {
  return path.startsWith('/admin/') && path !== '/admin/login'
}

async function request(path, { method = 'GET', body, auth = true } = {}) {
  const headers = {}
  let payload
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    payload = JSON.stringify(body)
  }
  if (auth && needsAdminJWT(path)) {
    const token = getToken()
    if (token) headers['Authorization'] = `Bearer ${token}`
  }

  let res
  try {
    res = await fetch(path, { method, headers, body: payload, credentials: 'same-origin' })
  } catch (err) {
    throw new ApiError(0, 'network_error', `Cannot reach control plane: ${err.message}`)
  }

  const text = await res.text()
  let data = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }

  if (!res.ok) {
    const code = data && typeof data === 'object' ? data.error : undefined
    const description = data && typeof data === 'object'
      ? data.error_description || data.error || `Request failed (${res.status})`
      : `Request failed (${res.status})`
    if (res.status === 401 && needsAdminJWT(path)) {
      clearSession()
      window.dispatchEvent(new Event('bastio:unauthorized'))
    }
    throw new ApiError(res.status, code, description)
  }
  return data
}

export const api = {
  get: (path) => request(path),
  post: (path, body, opts) => request(path, { method: 'POST', body, ...opts }),
  put: (path, body, opts) => request(path, { method: 'PUT', body, ...opts }),
  del: (path, opts) => request(path, { method: 'DELETE', ...opts }),
  login: (token) => request('/admin/login', { method: 'POST', body: { token }, auth: false }),
}

function sleep(ms, shouldCancel) {
  return new Promise((resolve, reject) => {
    const id = setTimeout(() => {
      shouldCancel?.() ? reject(new DeviceFlowCancelled()) : resolve()
    }, ms)
    if (shouldCancel?.()) {
      clearTimeout(id)
      reject(new DeviceFlowCancelled())
    }
  })
}

/**
 * Runs the RFC 8628 device flow used by the CLI, then exchanges the Bastio
 * access token for an admin JWT via /admin/login. Progress is reported through
 * onState so the UI can show the user code before polling starts.
 */
export async function startDeviceLogin({ onState = () => {}, shouldCancel = () => false } = {}) {
  const dc = await request('/device/code', { method: 'POST', body: {}, auth: false })
  if (shouldCancel()) throw new DeviceFlowCancelled()

  onState({ phase: 'polling', device: dc })
  // The control plane emits time.Duration as nanoseconds (e.g. 1000000000 for
  // 1s), while older/other IdPs may report seconds. Normalise both to ms so a
  // browser never waits ~31 years before its first /token poll.
  const rawInterval = Number(dc.interval) || 5
  const intervalMs = rawInterval > 1e6 ? rawInterval / 1e6 : rawInterval * 1000
  let interval = Math.max(1000, intervalMs)
  const deadline = Date.now() + (Number(dc.expires_in) || 600) * 1000

  while (Date.now() < deadline) {
    await sleep(interval, shouldCancel)
    let tokens
    try {
      tokens = await request('/token', {
        method: 'POST',
        body: { grant_type: 'device_code', device_code: dc.device_code },
        auth: false,
      })
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'slow_down') {
          interval += 5000
          continue
        }
        if (err.code === 'authorization_pending') continue
        if (err.code === 'expired_token') break
      }
      throw err
    }

    if (shouldCancel()) throw new DeviceFlowCancelled()
    if (!tokens || !tokens.access_token) {
      throw new ApiError(0, 'invalid_response', 'Token endpoint did not return an access token')
    }
    const identity = await api.login(tokens.access_token)
    if (shouldCancel()) throw new DeviceFlowCancelled()
    if (!identity || !identity.access_token) {
      throw new ApiError(0, 'invalid_response', 'Login endpoint did not return an admin token')
    }
    setSession(identity.access_token, identity)
    onState({ phase: 'success', identity })
    return identity
  }
  throw new ApiError(0, 'expired_token', 'The device code expired. Start a new login.')
}

// ---- response normalization ------------------------------------------------
// The admin handlers return Go structs without json tags for users, groups,
// sessions, audit events and gateways ("ID", "UserEmail", ...), while policy
// objects use snake_case. These helpers accept both shapes so the UI keeps
// working if the backend adds tags later.

export function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined
  for (const key of keys) {
    if (obj[key] !== undefined && obj[key] !== null) return obj[key]
  }
  return undefined
}

const asArray = (v) => (Array.isArray(v) ? v : [])

export function normalizeUser(raw) {
  return {
    id: String(pick(raw, 'id', 'ID') || ''),
    email: String(pick(raw, 'email', 'Email') || ''),
    displayName: String(pick(raw, 'displayName', 'DisplayName') || ''),
    status: String(pick(raw, 'status', 'Status') || 'active'),
  }
}

export function normalizeGroup(raw) {
  return {
    id: String(pick(raw, 'id', 'ID') || ''),
    name: String(pick(raw, 'name', 'Name') || ''),
    source: String(pick(raw, 'source', 'Source') || 'local'),
  }
}

export function normalizeSession(raw) {
  return {
    id: String(pick(raw, 'id', 'ID') || ''),
    userID: String(pick(raw, 'userID', 'UserID', 'user_id') || ''),
    userEmail: String(pick(raw, 'userEmail', 'UserEmail', 'user_email') || ''),
    issuedAt: pick(raw, 'issuedAt', 'IssuedAt', 'issued_at'),
    expiresAt: pick(raw, 'expiresAt', 'ExpiresAt', 'expires_at'),
    revoked: Boolean(pick(raw, 'revoked', 'Revoked')),
    peerIP: String(pick(raw, 'peerIP', 'PeerIP', 'peer_ip') || ''),
    policyVersion: Number(pick(raw, 'policyVersion', 'PolicyVersion', 'policy_version') || 0),
  }
}

export function normalizeAudit(raw) {
  return {
    id: pick(raw, 'id', 'ID'),
    actor: String(pick(raw, 'actor', 'Actor') || ''),
    action: String(pick(raw, 'action', 'Action') || ''),
    target: String(pick(raw, 'target', 'Target') || ''),
    metadata: pick(raw, 'metadata', 'Metadata'),
    createdAt: pick(raw, 'createdAt', 'CreatedAt', 'created_at'),
  }
}

export function normalizeGateway(raw) {
  return {
    id: String(pick(raw, 'id', 'ID') || ''),
    name: String(pick(raw, 'name', 'Name') || ''),
    region: String(pick(raw, 'region', 'Region') || ''),
    endpoint: String(pick(raw, 'endpoint', 'Endpoint') || ''),
    publicKey: String(pick(raw, 'publicKey', 'PublicKey', 'public_key') || ''),
    subnet: String(pick(raw, 'subnet', 'Subnet') || ''),
    // CIDRs this gateway declares itself responsible for (BASTIO_GW_DESTINATIONS).
    destinations: asArray(pick(raw, 'destinations', 'Destinations')).map(String),
    interface: String(pick(raw, 'interface', 'Interface') || ''),
    autoConnect: Boolean(pick(raw, 'autoConnect', 'AutoConnect', 'auto_connect')),
    status: String(pick(raw, 'status', 'Status') || ''),
    lastSeen: pick(raw, 'lastSeen', 'LastSeen', 'last_seen'),
    failedCommands: Number(pick(raw, 'failedCommands', 'FailedCommands', 'failed_commands') || 0),
  }
}

export function normalizeFailedCommand(raw) {
  return {
    id: pick(raw, 'id', 'ID'),
    kind: String(pick(raw, 'kind', 'Kind') || ''),
    target: String(pick(raw, 'target', 'Target') || ''),
    publicKey: String(pick(raw, 'public_key', 'publicKey', 'PublicKey') || ''),
    lastError: String(pick(raw, 'last_error', 'lastError', 'LastError') || ''),
    attempts: Number(pick(raw, 'attempts', 'Attempts') || 0),
    createdAt: pick(raw, 'created_at', 'createdAt', 'CreatedAt'),
    failedAt: pick(raw, 'failed_at', 'failedAt', 'FailedAt'),
  }
}

export function normalizeRule(raw) {
  const subjects = pick(raw, 'subjects', 'Subjects') || {}
  const tw = pick(raw, 'time_window', 'timeWindow', 'TimeWindow')
  return {
    id: String(pick(raw, 'id', 'ID') || ''),
    name: String(pick(raw, 'name', 'Name') || ''),
    priority: Number(pick(raw, 'priority', 'Priority') || 0),
    effect: String(pick(raw, 'effect', 'Effect') || 'allow'),
    subjects: {
      users: asArray(pick(subjects, 'users', 'Users')).map(String),
      groups: asArray(pick(subjects, 'groups', 'Groups')).map(String),
    },
    destinations: asArray(pick(raw, 'destinations', 'Destinations')).map(String),
    ports: asArray(pick(raw, 'ports', 'Ports')).map(Number),
    protocols: asArray(pick(raw, 'protocols', 'Protocols')).map(String),
    enabled: Boolean(pick(raw, 'enabled', 'Enabled')),
    timeWindow: tw ? {
      start: String(pick(tw, 'start', 'Start') || '00:00'),
      end: String(pick(tw, 'end', 'End') || '23:59'),
      days: asArray(pick(tw, 'days', 'Days')).map(String),
    } : null,
    devicePosture: (() => {
      const dp = pick(raw, 'device_posture', 'devicePosture', 'DevicePosture') || {}
      const out = {}
      Object.keys(dp).forEach((k) => { out[k] = String(dp[k]) })
      return out
    })(),
    dns: String(pick(raw, 'dns', 'DNS') || ''),
    fullTunnel: Boolean(pick(raw, 'full_tunnel', 'fullTunnel', 'FullTunnel')),
  }
}

export function normalizeDecision(raw) {
  return {
    allowed: Boolean(pick(raw, 'allowed', 'Allowed')),
    ruleID: String(pick(raw, 'rule_id', 'ruleID', 'RuleID') || ''),
    reason: String(pick(raw, 'reason', 'Reason') || ''),
    destinations: asArray(pick(raw, 'destinations', 'Destinations')).map(String),
    ports: asArray(pick(raw, 'ports', 'Ports')).map(Number),
    protocols: asArray(pick(raw, 'protocols', 'Protocols')).map(String),
    dns: String(pick(raw, 'dns', 'DNS') || ''),
    fullTunnel: Boolean(pick(raw, 'full_tunnel', 'fullTunnel', 'FullTunnel')),
    policyVersion: Number(pick(raw, 'policy_version', 'policyVersion', 'PolicyVersion') || 0),
  }
}

// The backend expects the exact snake_case policy.Rule shape.
export function ruleToPayload(rule) {
  return {
    name: rule.name.trim(),
    priority: Number(rule.priority) || 0,
    effect: rule.effect,
    subjects: {
      users: asArray(rule.subjects?.users),
      groups: asArray(rule.subjects?.groups),
    },
    destinations: asArray(rule.destinations).map((s) => String(s).trim()).filter(Boolean),
    ports: asArray(rule.ports).map(Number).filter((n) => Number.isInteger(n) && n > 0),
    protocols: asArray(rule.protocols).map((s) => String(s).trim()).filter(Boolean),
    enabled: Boolean(rule.enabled),
    time_window: rule.timeWindow
      ? {
          start: rule.timeWindow.start || '00:00',
          end: rule.timeWindow.end || '23:59',
          days: asArray(rule.timeWindow.days),
        }
      : null,
    device_posture: rule.devicePosture || {},
    dns: String(rule.dns || '').trim(),
    full_tunnel: Boolean(rule.fullTunnel),
  }
}

export function makeEmptyRule() {
  return {
    name: '',
    priority: 100,
    effect: 'allow',
    subjects: { users: [], groups: [] },
    destinations: [],
    ports: [],
    protocols: [],
    enabled: true,
    timeWindow: null,
    devicePosture: {},
    dns: '',
    fullTunnel: false,
  }
}
