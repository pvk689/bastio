import { useCallback, useEffect, useMemo, useState } from 'react'
import { Activity, Power, RefreshCw } from 'lucide-react'
import { api, normalizeSession } from '../api'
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

const LIMITS = [50, 100, 200, 500]
const STATE_OPTIONS = [
  { value: 'all', label: 'All states' },
  { value: 'active', label: 'Active' },
  { value: 'expired', label: 'Expired' },
  { value: 'revoked', label: 'Revoked' },
]
const STATE_TONE = { active: 'success', expired: 'warning', revoked: 'neutral' }

function sessionState(session, now = Date.now()) {
  if (session.revoked) return 'revoked'
  const expires = session.expiresAt ? new Date(session.expiresAt).getTime() : Number.NaN
  if (!Number.isNaN(expires) && expires <= now) return 'expired'
  return 'active'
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
                  </dl>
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
  const [limit, setLimit] = useState(50)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [stateFilter, setStateFilter] = useState('all')
  const [gatewayFilter, setGatewayFilter] = useState('all')
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)
  const [detailID, setDetailID] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.get(`/admin/sessions?limit=${limit}`)
      setSessions((Array.isArray(data) ? data : []).map(normalizeSession))
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [limit])

  useEffect(() => { load() }, [load])

  const rows = useMemo(() => {
    const now = Date.now()
    return sessions.map((session) => {
      const peers = sessionPeers(session)
      const gatewayMap = new Map()
      for (const peer of peers) {
        const name = gatewayLabel(peer)
        if (!gatewayMap.has(name)) gatewayMap.set(name, peer.gatewayStatus || '')
      }
      const gateways = [...gatewayMap.entries()].map(([name, status]) => ({ name, status }))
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

  const gatewayOptions = useMemo(() => {
    const names = new Set()
    for (const row of rows) {
      for (const gateway of row.gateways) names.add(gateway.name)
    }
    return [
      { value: 'all', label: 'All gateways' },
      ...[...names]
        .sort((a, b) => a.localeCompare(b))
        .map((name) => ({ value: name, label: name === 'embedded' ? 'Embedded gateway' : name })),
    ]
  }, [rows])

  useEffect(() => {
    if (gatewayFilter !== 'all' && !gatewayOptions.some((option) => option.value === gatewayFilter)) {
      setGatewayFilter('all')
    }
  }, [gatewayFilter, gatewayOptions])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return rows.filter((row) => {
      if (stateFilter !== 'all' && row.state !== stateFilter) return false
      if (gatewayFilter !== 'all' && !row.gateways.some((gateway) => gateway.name === gatewayFilter)) return false
      return !q || row.searchText.includes(q)
    })
  }, [gatewayFilter, query, rows, stateFilter])

  const revoke = async () => {
    if (!pending) return
    setBusy(true)
    try {
      const res = await api.post('/admin/sessions/revoke', { session_id: pending.id })
      const status = res?.status || 'revoked'
      const revokedAt = new Date().toISOString()
      setSessions((list) => list.map((session) => (
        session.id === pending.id
          ? { ...session, revoked: true, revokedAt: session.revokedAt || revokedAt }
          : session
      )))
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

  const active = rows.filter((row) => row.state === 'active').length
  const expired = rows.filter((row) => row.state === 'expired').length
  const revoked = rows.filter((row) => row.state === 'revoked').length
  const limitOptions = LIMITS.map((n) => ({ value: String(n), label: String(n) }))
  const selected = useMemo(() => rows.find((row) => row.id === detailID) || null, [detailID, rows])
  const shownDetail = useLast(selected)
  const hasFilters = Boolean(query.trim()) || stateFilter !== 'all' || gatewayFilter !== 'all'

  const clearFilters = () => {
    setQuery('')
    setStateFilter('all')
    setGatewayFilter('all')
  }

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
        description="Active, expired and revoked Bastio sessions with their peer profiles and gateways. Revoking one tears down every peer and releases its IP leases immediately."
        actions={(
          <Button icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={load} disabled={loading}>
            Refresh
          </Button>
        )}
      />

      {error && (
        <Alert tone="danger" title="Could not load sessions" onDismiss={() => setError(null)}>
          {errorMessage(error)}
        </Alert>
      )}

      <div className="metric-grid">
        <MetricCard label="Shown" value={rows.length} context="Most recent sessions" />
        <MetricCard label="Active" value={active} context="Not revoked or expired" />
        <MetricCard label="Expired" value={expired} context="Awaiting cleanup" />
        <MetricCard label="Revoked" value={revoked} context="Access removed" />
      </div>

      <div className="toolbar">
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
        <div className="toolbar-select">
          <Select
            label="Limit"
            value={String(limit)}
            onValueChange={(value) => setLimit(Number(value))}
            options={limitOptions}
          />
        </div>
        {hasFilters && (
          <Button variant="ghost" onClick={clearFilters}>Clear filters</Button>
        )}
        <span className="result-count">{filtered.length} of {rows.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading sessions..." lines={4} /> : filtered.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<Activity size={24} strokeWidth={1.5} />}
            title={hasFilters ? 'No matching sessions' : 'No sessions'}
            description={hasFilters ? 'Try a different search or clear the filters.' : 'Sessions appear here when users connect.'}
            action={hasFilters ? <Button variant="secondary" onClick={clearFilters}>Clear filters</Button> : undefined}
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
