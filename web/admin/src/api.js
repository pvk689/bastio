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

// The Google callback redirects to /ui/?login_code=... The code is a bearer
// credential and must not stay in the address bar (history, screenshots, shared
// links), so it is read once and removed with history.replaceState: the page
// itself does not reload and the rest of the URL (hash route) is kept.
//
// The result is memoised for this page load: React's StrictMode dev build calls
// a state initializer twice, and the second call would otherwise find an empty
// code after the first one stripped the URL.
let loginCodeHandoff = null
export function takeLoginCodeFromURL() {
  if (loginCodeHandoff !== null) return loginCodeHandoff
  loginCodeHandoff = ''
  try {
    const url = new URL(window.location.href)
    const code = url.searchParams.get('login_code') || ''
    if (!code) return loginCodeHandoff
    url.searchParams.delete('login_code')
    window.history.replaceState({}, '', `${url.pathname}${url.search}${url.hash}`)
    loginCodeHandoff = code
  } catch {
    loginCodeHandoff = ''
  }
  return loginCodeHandoff
}

function needsAdminJWT(path) {
  return path.startsWith('/admin/') && path !== '/admin/login'
}

async function request(path, { method = 'GET', body, auth = true, signal, withResponse = false } = {}) {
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
    res = await fetch(path, { method, headers, body: payload, credentials: 'same-origin', signal })
  } catch (err) {
    if (signal?.aborted || err?.name === 'AbortError') {
      const aborted = new Error('Request aborted')
      aborted.name = 'AbortError'
      aborted.code = 'aborted'
      throw aborted
    }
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
  if (withResponse) return { data, headers: res.headers, status: res.status }
  return data
}

export const api = {
  get: (path, opts) => request(path, opts),
  // Same as api.get but returns { data, headers, status } for endpoints that
  // expose pagination metadata in response headers (for example audit has_more).
  getWithResponse: (path, opts) => request(path, { ...opts, withResponse: true }),
  post: (path, body, opts) => request(path, { method: 'POST', body, ...opts }),
  put: (path, body, opts) => request(path, { method: 'PUT', body, ...opts }),
  del: (path, opts) => request(path, { method: 'DELETE', ...opts }),
  // Exchanges the one-time code of a `context=ui` Google login for a
  // short-lived admin JWT. A code minted for the CLI is refused server-side.
  login: (loginCode) => request('/admin/login', { method: 'POST', body: { login_code: loginCode }, auth: false }),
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

export function normalizeSessionPeer(raw) {
  const telemetry = pick(raw, 'telemetry', 'Telemetry')
  return {
    id: String(pick(raw, 'id', 'ID') || ''),
    publicKey: String(pick(raw, 'publicKey', 'PublicKey', 'public_key') || ''),
    assignedIP: String(pick(raw, 'assignedIP', 'assignedIp', 'assigned_ip', 'AssignedIP') || ''),
    assignedIPv6: String(pick(raw, 'assignedIPv6', 'assigned_ipv6', 'AssignedIPv6') || ''),
    gatewayID: String(pick(raw, 'gatewayID', 'gatewayId', 'gateway_id', 'GatewayID') || ''),
    gatewayName: String(pick(raw, 'gatewayName', 'gateway_name', 'GatewayName') || ''),
    gatewayRegion: String(pick(raw, 'gatewayRegion', 'gateway_region', 'GatewayRegion') || ''),
    gatewayStatus: String(pick(raw, 'gatewayStatus', 'gateway_status', 'GatewayStatus') || ''),
    createdAt: pick(raw, 'createdAt', 'CreatedAt', 'created_at'),
    telemetry: telemetry && typeof telemetry === 'object' ? {
      rxBytes: pick(telemetry, 'rxBytes', 'RXBytes', 'rx_bytes'),
      txBytes: pick(telemetry, 'txBytes', 'TXBytes', 'tx_bytes'),
      lastHandshakeAt: pick(telemetry, 'lastHandshakeAt', 'LastHandshakeAt', 'last_handshake_at') || null,
      observedAt: pick(telemetry, 'observedAt', 'ObservedAt', 'observed_at') || null,
    } : null,
  }
}

export function normalizeSession(raw) {
  return {
    id: String(pick(raw, 'id', 'ID') || ''),
    userID: String(pick(raw, 'userID', 'UserID', 'user_id') || ''),
    userEmail: String(pick(raw, 'userEmail', 'UserEmail', 'user_email') || ''),
    userDisplayName: String(pick(raw, 'userDisplayName', 'UserDisplayName', 'user_display_name', 'displayName') || ''),
    userStatus: String(pick(raw, 'userStatus', 'UserStatus', 'user_status') || ''),
    issuedAt: pick(raw, 'issuedAt', 'IssuedAt', 'issued_at'),
    expiresAt: pick(raw, 'expiresAt', 'ExpiresAt', 'expires_at'),
    revoked: Boolean(pick(raw, 'revoked', 'Revoked')),
    revokedAt: pick(raw, 'revokedAt', 'RevokedAt', 'revoked_at'),
    peerIP: String(pick(raw, 'peerIP', 'PeerIP', 'peer_ip') || ''),
    policyVersion: Number(pick(raw, 'policyVersion', 'PolicyVersion', 'policy_version') || 0),
    peers: asArray(pick(raw, 'peers', 'Peers')).map(normalizeSessionPeer),
  }
}

export function normalizeSessionPage(raw) {
  return {
    items: asArray(pick(raw, 'items', 'Items')).map(normalizeSession),
    hasMore: Boolean(pick(raw, 'hasMore', 'HasMore', 'has_more')),
    nextBefore: pick(raw, 'nextBefore', 'NextBefore', 'next_before') || '',
    nextBeforeID: pick(raw, 'nextBeforeID', 'NextBeforeID', 'next_before_id') || '',
    total: Number(pick(raw, 'total', 'Total') || 0),
    filtered: Number(pick(raw, 'filtered', 'Filtered') || 0),
    counts: pick(raw, 'counts', 'Counts') || {},
    filteredCounts: pick(raw, 'filteredCounts', 'FilteredCounts', 'filtered_counts') || {},
  }
}

export function normalizeAudit(raw) {
  return {
    id: pick(raw, 'id', 'ID'),
    actor: String(pick(raw, 'actor', 'Actor') || ''),
    actorEmail: String(pick(raw, 'actorEmail', 'ActorEmail', 'actor_email') || ''),
    actorName: String(pick(raw, 'actorName', 'ActorName', 'actor_name') || ''),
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
    healthStatus: String(pick(raw, 'healthStatus', 'HealthStatus', 'health_status') || pick(raw, 'status', 'Status') || ''),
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
