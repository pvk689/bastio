import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Activity, Power, RefreshCw } from 'lucide-react'
import { api, normalizeGateway, normalizeSessionPage } from '../api'
import {
  Button, ConfirmDialog, KeyValue, LoadingBlock, PageHeader, SearchInput, useLast, useToast,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Avatar } from '../components/arc/avatar/avatar'
import { Badge } from '../components/arc/badge/badge'
import { Drawer, DrawerContent } from '../components/arc/drawer/drawer'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { MetricCard } from '../components/arc/metric-card/metric-card'
import { Select } from '../components/arc/select/select'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { errorMessage, formatCompactTime, formatFullTime, formatIP, formatRelative, shortID } from '../utils'

const LIMIT = 50
const STATE_OPTIONS = [
  { value: 'all', label: 'All states' },
  { value: 'active', label: 'Active' },
  { value: 'expired', label: 'Expired' },
  { value: 'revoked', label: 'Revoked' },
]
const STATE_TONE = { active: 'success', expired: 'warning', revoked: 'neutral' }

function formatBytesExact(value) {
  if (value === null || value === undefined || value === '') return '-'
  if (typeof value === 'number' && !Number.isSafeInteger(value)) return '-'
  let bytes
  try { bytes = BigInt(value) } catch { return '-' }
  if (bytes < 0n) return '-'
  const grouped = bytes.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB']
  let unit = 0
  let divisor = 1n
  while (unit < units.length - 1 && bytes >= divisor * 1024n) { divisor *= 1024n; unit++ }
  if (!unit) return `${grouped} B`
  const tenths = (bytes * 10n + divisor / 2n) / divisor
  return `${grouped} B (${tenths / 10n}.${tenths % 10n} ${units[unit]})`
}

function peerTelemetry(peer) {
  const telemetry = peer.telemetry
  if (!telemetry || telemetry.rxBytes === undefined || telemetry.txBytes === undefined || !telemetry.observedAt) return null
  const observed = new Date(telemetry.observedAt).getTime()
  if (!Number.isFinite(observed) || observed > Date.now() || Date.now() - observed > 90_000) return null
  return telemetry
}

function sessionState(session, now = Date.now()) {
  if (session.revoked) return 'revoked'
  const expires = session.expiresAt ? new Date(session.expiresAt).getTime() : Number.NaN
  if (!Number.isNaN(expires) && expires <= now) return 'expired'
  return 'active'
}

function pendingMatchesFilters(session, filters) {
  if (filters.stateFilter !== 'all' && sessionState(session) !== filters.stateFilter) return false
  if (filters.gatewayFilter === 'all') return true
  return sessionPeers(session).some((peer) => (peer.gatewayID || 'embedded') === filters.gatewayFilter)
}

function gatewayLabel(peer) {
  if (peer.gatewayName) return peer.gatewayName
  if (peer.gatewayID) return shortID(peer.gatewayID, 8)
  return 'embedded'
}

function sessionPeers(session) {
  if (session.peers.length) return session.peers
  if (session.peerIP) {
    return [{
      id: 'legacy-primary',
      publicKey: '',
      assignedIP: session.peerIP,
      assignedIPv6: '',
      gatewayID: '',
      gatewayName: '',
      gatewayRegion: '',
      gatewayStatus: '',
      createdAt: null,
    }]
  }
  return []
}

function revokeMessage(session) {
  const name = session.userDisplayName || session.userEmail || session.id
  const count = session.peerCount ?? 0
  if (count > 0) {
    return `${name} will be disconnected now. Its ${count} peer profile${count === 1 ? '' : 's'}, firewall rules and IP leases will be removed.`
  }
  return `${name} will be disconnected now. This session has no peer profiles; the session will be revoked.`
}

function SessionDetail({ session, onRevoke }) {
  const peers = session.peersResolved || sessionPeers(session)
  const state = session.state || sessionState(session)
  const name = session.userDisplayName || session.userEmail || shortID(session.userID, 8)
  return (
    <div className="drawer-stack">
      <div className="detail-identity">
        <Avatar name={name} size="lg" />
        <div className="cell-copy">
          <strong>{name}</strong>
          <span className="muted small">{session.userEmail || 'No email recorded'}</span>
        </div>
        <span className="detail-badges">
          <Badge tone={STATE_TONE[state] || 'neutral'} dot>{state}</Badge>
        </span>
      </div>

      {session.userStatus === 'disabled' && (
        <Alert tone="warning" title="User account is disabled">
          New connections are blocked and active sessions are revoked when an account is disabled.
        </Alert>
      )}

      <section className="detail-section" aria-label="Session overview">
        <h3 className="section-title">Session</h3>
        <dl className="kv-list">
          <KeyValue k="Session ID" v={session.id} mono />
          <KeyValue k="User email" v={session.userEmail || '-'} />
          <KeyValue k="Display name" v={session.userDisplayName || '-'} />
          <KeyValue k="User ID" v={session.userID || '-'} mono />
          <KeyValue
            k="Account status"
            v={session.userStatus
              ? <Badge tone={session.userStatus === 'active' ? 'success' : 'warning'} dot>{session.userStatus}</Badge>
              : '-'}
          />
          <KeyValue k="State" v={<Badge tone={STATE_TONE[state] || 'neutral'} dot>{state}</Badge>} />
          <KeyValue k="Issued at" v={formatFullTime(session.issuedAt)} />
          <KeyValue k="Expires at" v={(
            <span>
              {formatFullTime(session.expiresAt)}
              {session.expiresAt && <span className="cell-sub">{formatRelative(session.expiresAt)}</span>}
            </span>
          )} />
          {session.revokedAt && <KeyValue k="Revoked at" v={formatFullTime(session.revokedAt)} />}
          <KeyValue k="Policy version" v={session.policyVersion ?? '-'} mono />
          <KeyValue k="Peer profiles" v={peers.length} />
        </dl>
      </section>

      <section className="detail-section" aria-label="Peers and gateways">
        <h3 className="section-title">Peers and gateways</h3>
        {peers.length === 0 ? (
          <p className="muted small">No peer rows remain for this session. Its IP leases have been released.</p>
        ) : (
          <div className="detail-cards">
            {peers.map((peer, index) => {
              const label = peer.gatewayName || (peer.gatewayID ? shortID(peer.gatewayID, 8) : 'Embedded gateway')
              return (
                <article className="detail-card" key={peer.id || `${label}-${index}`}>
                  <header className="detail-card-head">
                    <strong>{label}</strong>
                    {peer.gatewayID ? (
                      <Badge tone={peer.gatewayStatus === 'online' ? 'success' : 'neutral'} dot>
                        {peer.gatewayStatus || 'unknown'}
                      </Badge>
                    ) : (
                      <Badge tone="neutral">local gateway</Badge>
                    )}
                  </header>
                  <dl className="kv-list">
                    <KeyValue k="Gateway ID" v={peer.gatewayID || 'Embedded (no remote gateway)'} mono={Boolean(peer.gatewayID)} />
                    {peer.gatewayRegion && <KeyValue k="Region" v={peer.gatewayRegion} />}
                    <KeyValue k="Assigned IPv4" v={formatIP(peer.assignedIP)} mono />
                    <KeyValue k="Assigned IPv6" v={peer.assignedIPv6 ? formatIP(peer.assignedIPv6) : '-'} mono />
                    {peer.publicKey && <KeyValue k="Public key" v={peer.publicKey} mono />}
                    <KeyValue k="Peer created" v={formatFullTime(peer.createdAt)} />
                    {peerTelemetry(peer) ? (
                      <>
                        <KeyValue k="Received by gateway (RX)" v={formatBytesExact(peer.telemetry.rxBytes)} mono />
                        <KeyValue k="Sent by gateway (TX)" v={formatBytesExact(peer.telemetry.txBytes)} mono />
                        <KeyValue k="Last handshake" v={peer.telemetry.lastHandshakeAt ? formatFullTime(peer.telemetry.lastHandshakeAt) : 'Never observed'} />
                        <KeyValue k="Sample observed" v={peer.telemetry.observedAt ? <span>{formatFullTime(peer.telemetry.observedAt)}{formatRelative(peer.telemetry.observedAt) && <span className="cell-sub">{formatRelative(peer.telemetry.observedAt)}</span>}</span> : 'Timestamp unavailable'} />
                      </>
                    ) : <p className="peer-telemetry-empty">{peer.telemetry ? 'Traffic sample is older than 90 seconds or its timestamp is invalid.' : 'Traffic telemetry unavailable or expired.'}</p>}
                  </dl>
                  {peerTelemetry(peer) && <p className="peer-telemetry-note">Cumulative gateway counters, not rates. Snapshot may be up to 90 seconds old.</p>}
                </article>
              )
            })}
          </div>
        )}
      </section>

      <div className="detail-actions">
        {state === 'revoked' ? (
          <span className="muted small">
            {session.revokedAt ? `Revoked ${formatFullTime(session.revokedAt)}.` : 'This session is revoked.'}
          </span>
        ) : (
          <Button
            variant="danger"
            icon={<Power size={15} strokeWidth={1.75} />}
            aria-label={`Revoke session for ${name}`}
            onClick={() => onRevoke(session)}
          >
            Revoke session
          </Button>
        )}
      </div>
    </div>
  )
}

export default function Sessions() {
  const notify = useToast()
  const [sessions, setSessions] = useState([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [stateFilter, setStateFilter] = useState('all')
  const [gatewayFilter, setGatewayFilter] = useState('all')
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)
  const [detailID, setDetailID] = useState('')
  const [cursor, setCursor] = useState(null)
  const [hasMore, setHasMore] = useState(false)
  const [counts, setCounts] = useState({ total: 0, filtered: 0, counts: {}, filteredCounts: {} })
  const [gatewayChoices, setGatewayChoices] = useState([{ value: 'all', label: 'All gateways' }, { value: 'embedded', label: 'Embedded gateway' }])
  const [gatewayListError, setGatewayListError] = useState(null)
  const [stale, setStale] = useState(false)
  const sequence = useRef(0)
  const sessionsCount = useRef(0)
  const current = useRef({ query, stateFilter, gatewayFilter })
  const didMount = useRef(false)
  const gatewayRequest = useRef(0)
  sessionsCount.current = sessions.length
  current.current = { query, stateFilter, gatewayFilter }

  const load = useCallback(async ({ append = false, reset = false, preserve = false } = {}) => {
    const id = ++sequence.current
    if (reset && !preserve) {
      setSessions([])
      setCursor(null)
      setHasMore(false)
    }
    setLoading(true)
    if (reset || !append) setRefreshing(true)
    setError(null)
    const filters = current.current
    const params = new URLSearchParams({ limit: String(LIMIT), q: filters.query.trim(), state: filters.stateFilter })
    if (filters.gatewayFilter !== 'all') params.set('gateway_id', filters.gatewayFilter)
    const next = reset ? null : append ? cursor : null
    if (next) { params.set('before', next.issuedAt); params.set('before_id', next.id) }
    try {
      const data = normalizeSessionPage(await api.get(`/admin/sessions/page?${params}`))
      if (id !== sequence.current) return
      setSessions((old) => {
        if (!append) return data.items
        const seen = new Set(old.map((item) => item.id))
        return [...old, ...data.items.filter((item) => !seen.has(item.id))]
      })
      setCursor(data.hasMore && data.items.length ? { issuedAt: data.nextBefore, id: data.nextBeforeID } : null)
      setHasMore(data.hasMore)
      setCounts({ total: data.total, filtered: data.filtered, counts: data.counts, filteredCounts: data.filteredCounts })
      setStale(false)
    } catch (err) {
      if (id === sequence.current) { setError(err); setStale(sessionsCount.current > 0) }
    } finally {
      if (id === sequence.current) { setLoading(false); setRefreshing(false) }
    }
  }, [cursor])

  const loadGatewayChoices = useCallback(async () => {
    const id = ++gatewayRequest.current
    try {
      const data = await api.get('/admin/gateways')
      if (id !== gatewayRequest.current) return
      const gateways = (Array.isArray(data) ? data : []).map(normalizeGateway)
        .filter((gateway) => gateway.id)
        .map((gateway) => ({ value: gateway.id, label: gateway.name || shortID(gateway.id, 8) }))
      setGatewayChoices([{ value: 'all', label: 'All gateways' }, { value: 'embedded', label: 'Embedded gateway' }, ...gateways])
      setGatewayListError(null)
    } catch (err) {
      if (id === gatewayRequest.current) setGatewayListError(err)
    }
  }, [])

  useEffect(() => { void loadGatewayChoices() }, [loadGatewayChoices])

  useEffect(() => {
    if (!didMount.current) { didMount.current = true; void load({ reset: true }); return }
    const timer = window.setTimeout(() => { setCursor(null); setHasMore(false); void load({ reset: true }) }, 0)
    return () => window.clearTimeout(timer)
  }, [query, stateFilter, gatewayFilter])
  useEffect(() => () => { sequence.current++; gatewayRequest.current++ }, [])

  const resetFilters = () => { setQuery(''); setStateFilter('all'); setGatewayFilter('all') }
  const refresh = () => { setDetailID(''); setSessions([]); setLoading(true); setRefreshing(true); void load({ reset: true, preserve: true }); void loadGatewayChoices() }

  const rows = useMemo(() => {
    const now = Date.now()
    return sessions.map((session) => {
      const peers = sessionPeers(session)
      const gatewayMap = new Map()
      for (const peer of peers) {
        const name = gatewayLabel(peer)
        if (!gatewayMap.has(name)) gatewayMap.set(name, peer.gatewayStatus || '')
      }
      const gateways = [...gatewayMap.entries()].map(([name, status]) => ({ name, status, id: peers.find((peer) => gatewayLabel(peer) === name)?.gatewayID || '' }))
      const primary = peers[0]
      const primaryIP = session.peerIP || primary?.assignedIP || ''
      const primaryIPv6 = primary?.assignedIPv6 || ''
      const state = sessionState(session, now)
      const userLabel = session.userDisplayName || session.userEmail || shortID(session.userID, 8)
      return {
        ...session,
        peersResolved: peers,
        state,
        userLabel,
        peerCount: peers.length,
        primaryIP,
        ipText: formatIP(primaryIP),
        primaryIPv6Text: formatIP(primaryIPv6),
        gateways,
        gatewayText: gateways.map((gateway) => gateway.name).join(', '),
        searchText: [
          session.id,
          session.userID,
          session.userEmail,
          session.userDisplayName,
          session.userStatus,
          primaryIP,
          primaryIPv6,
          ...peers.flatMap((peer) => [
            peer.publicKey,
            peer.assignedIP,
            peer.assignedIPv6,
            gatewayLabel(peer),
            peer.gatewayRegion,
            peer.gatewayStatus,
          ]),
        ].filter(Boolean).join(' ').toLowerCase(),
      }
    })
  }, [sessions])

  const gatewayOptions = gatewayChoices

  const filtered = rows

  const revoke = async () => {
    if (!pending) return
    setBusy(true)
    try {
      const res = await api.post('/admin/sessions/revoke', { session_id: pending.id })
      const status = res?.status || 'revoked'
      const revokedAt = new Date().toISOString()
      setSessions((list) => list.map((session) => session.id === pending.id
        ? { ...session, revoked: true, revokedAt: session.revokedAt || revokedAt }
        : session))
      if (status !== 'already_revoked') setCounts((value) => {
        const activeDelta = sessionState(pending) === 'active' ? 1 : 0
        const matches = pendingMatchesFilters(pending, current.current)
        const filtered = matches && (current.current.stateFilter === 'all' || current.current.stateFilter === sessionState(pending))
        const filteredDelta = filtered && (current.current.stateFilter === 'active' || current.current.stateFilter === 'expired') ? -1 : 0
        const activeFilteredDelta = filtered && activeDelta && current.current.stateFilter !== 'revoked' ? 1 : 0
        const expiredFilteredDelta = filtered && sessionState(pending) === 'expired' && current.current.stateFilter !== 'revoked' ? 1 : 0
        return {
          ...value,
          counts: { ...value.counts, active: Math.max(0, (value.counts.active || 0) - activeDelta), revoked: (value.counts.revoked || 0) + 1 },
          filtered: value.filtered + filteredDelta,
          filteredCounts: {
            ...value.filteredCounts,
            active: Math.max(0, (value.filteredCounts.active || 0) - activeFilteredDelta),
            expired: Math.max(0, (value.filteredCounts.expired || 0) - expiredFilteredDelta),
            revoked: (value.filteredCounts.revoked || 0) + (filtered && current.current.stateFilter !== 'active' && current.current.stateFilter !== 'expired' ? 1 : 0),
          },
        }
      })
      const label = pending.userDisplayName || pending.userEmail || shortID(pending.userID, 8)
      notify({
        tone: status === 'already_revoked' ? 'info' : 'success',
        title: status === 'already_revoked' ? 'Already revoked' : 'Session revoked',
        message: `${label} · ${shortID(pending.id, 8)}`,
      })
      setPending(null)
    } catch (err) {
      notify({ tone: 'error', title: 'Could not revoke session', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  const hasFilters = Boolean(query.trim()) || stateFilter !== 'all' || gatewayFilter !== 'all'
  const summaryCounts = hasFilters ? counts.filteredCounts : counts.counts
  const active = summaryCounts.active || 0
  const expired = summaryCounts.expired || 0
  const revoked = summaryCounts.revoked || 0
  const selected = useMemo(() => rows.find((row) => row.id === detailID) || null, [detailID, rows])
  const shownDetail = useLast(selected)

  const columns = [
    {
      key: 'userLabel',
      label: 'User',
      width: 180,
      render: (_value, session) => (
        <button
          type="button"
          className="cell-button"
          onClick={() => setDetailID(session.id)}
          aria-label={`View session details for ${session.userLabel}`}
        >
          <span className="cell-copy">
            <span className="cell-name-row">
              <strong className="cell-name">{session.userLabel}</strong>
              {session.userStatus === 'disabled' && <Badge tone="warning" size="sm">disabled</Badge>}
            </span>
            {session.userDisplayName && session.userEmail && (
              <small className="cell-sub">{session.userEmail}</small>
            )}
            <small className="cell-sub mono">{shortID(session.id, 8)}</small>
          </span>
        </button>
      ),
    },
    {
      key: 'state',
      label: 'State',
      width: 122,
      render: (_value, session) => (
        <span className="cell-copy">
          <Badge tone={STATE_TONE[session.state] || 'neutral'} dot>{session.state}</Badge>
          {session.state === 'revoked' && session.revokedAt && (
            <small className="cell-sub" title={formatFullTime(session.revokedAt)}>
              {formatRelative(session.revokedAt)}
            </small>
          )}
          {session.state === 'expired' && (
            <small className="cell-sub" title={formatFullTime(session.expiresAt)}>
              {formatRelative(session.expiresAt)}
            </small>
          )}
        </span>
      ),
    },
    {
      key: 'gatewayText',
      label: 'Gateways',
      width: 104,
      render: (_value, session) => (
        <span className="cell-copy">
          {session.gateways.length ? (
            <span className="chip-list">
              {session.gateways.map((gateway) => (
                <Badge
                  key={gateway.name}
                  size="sm"
                  tone={gateway.name === 'embedded' ? 'neutral' : gateway.status === 'online' ? 'success' : 'warning'}
                  title={gateway.status || undefined}
                >
                  {gateway.name}
                </Badge>
              ))}
            </span>
          ) : <span className="muted">No peers</span>}
          {session.peerCount > 1 && <small className="cell-sub">{session.peerCount} profiles</small>}
        </span>
      ),
    },
    {
      key: 'ipText',
      label: 'Assigned IP',
      width: 164,
      render: (_value, session) => (
        <span className="cell-copy">
          <span className="mono">{session.ipText}</span>
          {session.primaryIPv6Text !== '-' && (
            <small className="cell-sub mono">{session.primaryIPv6Text}</small>
          )}
          {session.peerCount > 1 && <small className="cell-sub">+{session.peerCount - 1} more profiles</small>}
        </span>
      ),
    },
    {
      key: 'issuedAt',
      label: 'Issued',
      width: 148,
      render: (_value, session) => (
        <span className="nowrap" title={formatFullTime(session.issuedAt)}>{formatCompactTime(session.issuedAt)}</span>
      ),
    },
    {
      key: 'expiresAt',
      label: 'Expires',
      width: 152,
      render: (_value, session) => (
        <span className="cell-copy">
          <span className="nowrap" title={formatFullTime(session.expiresAt)}>{formatCompactTime(session.expiresAt)}</span>
          {session.expiresAt && <small className="cell-sub" title={formatFullTime(session.expiresAt)}>{formatRelative(session.expiresAt)}</small>}
        </span>
      ),
    },
    {
      key: 'policyVersion',
      label: 'Policy v',
      numeric: true,
      width: 60,
      render: (_value, session) => (session.policyVersion || '-'),
    },
    {
      key: 'actions',
      label: 'Actions',
      sortable: false,
      width: 172,
      render: (_value, session) => (
        <div className="row-actions">
          <Button
            size="sm"
            variant="secondary"
            aria-label={`View details for session ${session.userLabel}`}
            onClick={() => setDetailID(session.id)}
          >
            Details
          </Button>
          <Button
            size="sm"
            variant="danger"
            disabled={session.revoked}
            aria-label={`Revoke session for ${session.userLabel}`}
            onClick={() => setPending(session)}
          >
            Revoke
          </Button>
        </div>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title="Sessions"
        description="Search and filter all Bastio sessions on the server. Results load newest first; each session includes every peer profile and gateway."
        actions={(
          <Button icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={refresh} disabled={refreshing} aria-busy={refreshing}>
            {refreshing ? 'Refreshing…' : 'Refresh'}
          </Button>
        )}
      />

      {error && (
        <Alert tone={stale ? 'warning' : 'danger'} title={stale ? 'Sessions may be out of date' : 'Could not load sessions'} onDismiss={() => setError(null)}>
          {errorMessage(error)}
        </Alert>
      )}
      {gatewayListError && <Alert tone="warning" title="Gateway options unavailable">{errorMessage(gatewayListError)} Sessions are still available; gateway filtering may be incomplete.</Alert>}

      <div className="metric-grid">
        <MetricCard label="Matching" value={counts.filtered} context={`${counts.total} total sessions · server-side filters`} />
        <MetricCard label="Active" value={active} context="All sessions · not limited to loaded rows" />
        <MetricCard label="Expired" value={expired} context="All sessions · not limited to loaded rows" />
        <MetricCard label="Revoked" value={revoked} context="All sessions · not limited to loaded rows" />
      </div>

      <div className="toolbar" aria-busy={loading}>
        <SearchInput
          value={query}
          onChange={setQuery}
          placeholder="Search by user, gateway, IP, public key or session ID"
          label="Search sessions"
        />
        <div className="toolbar-select toolbar-select-wide">
          <Select
            label="State"
            value={stateFilter}
            onValueChange={setStateFilter}
            options={STATE_OPTIONS}
          />
        </div>
        <div className="toolbar-select toolbar-select-wide">
          <Select
            label="Gateway"
            value={gatewayFilter}
            onValueChange={setGatewayFilter}
            options={gatewayOptions}
          />
        </div>
        {hasFilters && (
          <Button variant="ghost" onClick={resetFilters}>Clear filters</Button>
        )}
        <span className="result-count">{rows.length} loaded · {counts.filtered} matching</span>
      </div>

      {loading || refreshing ? <LoadingBlock label="Loading sessions..." lines={4} /> : filtered.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<Activity size={24} strokeWidth={1.5} />}
            title={hasFilters ? 'No matching sessions' : 'No sessions'}
            description={hasFilters ? 'Try a different search or clear the filters.' : 'Sessions appear here when users connect.'}
            action={hasFilters ? <Button variant="secondary" onClick={resetFilters}>Clear filters</Button> : undefined}
            label="Sessions"
          />
        </div>
      ) : (
        <SortableDataTable
          rows={filtered}
          columns={columns}
          rowKey="id"
          caption="Sessions"
          defaultSort={{ key: 'issuedAt', direction: 'desc' }}
          emptyMessage="No sessions to show"
        />
      )}

      {hasMore && <div className="load-older"><Button onClick={() => load({ append: true })} disabled={loading}>{loading ? 'Loading…' : 'Load older sessions'}</Button></div>}

      <Alert tone="info" title="Session revocation">
        Revoking a session tears down every peer profile (embedded and remote gateways), removes firewall
        rules and releases IP leases immediately. Revoking twice is safe and reports it as already revoked.
      </Alert>

      <Drawer open={Boolean(detailID)} onOpenChange={(open) => { if (!open) setDetailID('') }}>
        <DrawerContent
          title="Session details"
          description={shownDetail ? `${shownDetail.userLabel} · ${shortID(shownDetail.id, 8)}` : undefined}
          className="drawer-wide"
        >
          {shownDetail && <SessionDetail session={shownDetail} onRevoke={setPending} />}
        </DrawerContent>
      </Drawer>

      <ConfirmDialog
        open={Boolean(pending)}
        onClose={() => setPending(null)}
        onConfirm={revoke}
        title="Revoke this session?"
        confirmLabel="Revoke session"
        tone="danger"
        busy={busy}
        message={pending ? revokeMessage(pending) : ''}
      />
    </>
  )
}
