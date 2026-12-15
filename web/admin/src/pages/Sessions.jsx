import { useCallback, useEffect, useMemo, useState } from 'react'
import { Activity, Power, RefreshCw } from 'lucide-react'
import { api, normalizeSession } from '../api'
import {
  Button, ConfirmDialog, LoadingBlock, PageHeader, SearchInput, useToast,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Badge } from '../components/arc/badge/badge'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { MetricCard } from '../components/arc/metric-card/metric-card'
import { Select } from '../components/arc/select/select'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { errorMessage, formatTime, shortID } from '../utils'

const LIMITS = [50, 100, 200, 500]

export default function Sessions() {
  const notify = useToast()
  const [sessions, setSessions] = useState([])
  const [limit, setLimit] = useState(50)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)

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

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return sessions
    return sessions.filter((s) => [s.userEmail, s.userID, s.id, s.peerIP].some((v) => String(v).toLowerCase().includes(q)))
  }, [sessions, query])

  const revoke = async () => {
    if (!pending) return
    setBusy(true)
    try {
      const res = await api.post('/admin/sessions/revoke', { session_id: pending.id })
      const status = res?.status || 'revoked'
      setSessions((list) => list.map((s) => s.id === pending.id ? { ...s, revoked: true } : s))
      notify({
        tone: status === 'already_revoked' ? 'info' : 'success',
        title: status === 'already_revoked' ? 'Already revoked' : 'Session revoked',
        message: `${pending.userEmail} · ${shortID(pending.id, 8)}`,
      })
      setPending(null)
    } catch (err) {
      notify({ tone: 'error', title: 'Could not revoke session', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  const active = sessions.filter((s) => !s.revoked).length
  const limitOptions = LIMITS.map((n) => ({ value: String(n), label: String(n) }))

  const columns = [
    {
      key: 'userEmail',
      label: 'User',
      render: (_value, s) => (
        <span className="cell-copy">
          <strong>{s.userEmail || shortID(s.userID, 8)}</strong>
          <small className="cell-sub mono">{shortID(s.id, 8)}</small>
        </span>
      ),
    },
    {
      key: 'peerIP',
      label: 'Assigned IP',
      render: (_value, s) => <span className="mono">{s.peerIP || '-'}</span>,
    },
    {
      key: 'issuedAt',
      label: 'Issued',
      render: (_value, s) => <span className="nowrap">{formatTime(s.issuedAt)}</span>,
    },
    {
      key: 'expiresAt',
      label: 'Expires',
      render: (_value, s) => <span className="nowrap">{formatTime(s.expiresAt)}</span>,
    },
    {
      key: 'policyVersion',
      label: 'Policy v',
      numeric: true,
      render: (_value, s) => (s.policyVersion || '-'),
    },
    {
      key: 'revoked',
      label: 'State',
      render: (_value, s) => (
        <Badge tone={s.revoked ? 'neutral' : 'success'} dot>{s.revoked ? 'revoked' : 'active'}</Badge>
      ),
    },
    {
      key: 'actions',
      label: 'Actions',
      sortable: false,
      render: (_value, s) => (
        <div className="row-actions">
          <Button
            size="sm"
            variant="danger"
            icon={<Power size={15} strokeWidth={1.75} />}
            disabled={s.revoked}
            aria-label={`Revoke session for ${s.userEmail || shortID(s.userID, 8)}`}
            onClick={() => setPending(s)}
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
        description="Active and recent Bastio sessions. Revoking one tears down its peer and releases the IP lease immediately."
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
        <MetricCard label="Shown" value={sessions.length} context="Most recent sessions" />
        <MetricCard label="Active" value={active} context="Not revoked" />
        <MetricCard label="Revoked" value={sessions.length - active} context="Access removed" />
      </div>

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search by user, IP or session ID" label="Search sessions" />
        <div className="toolbar-select">
          <Select
            label="Limit"
            value={String(limit)}
            onValueChange={(value) => setLimit(Number(value))}
            options={limitOptions}
          />
        </div>
      </div>

      {loading ? <LoadingBlock label="Loading sessions..." lines={4} /> : filtered.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<Activity size={24} strokeWidth={1.5} />}
            title={query ? 'No matching sessions' : 'No sessions'}
            description={query ? 'Try a different search term.' : 'Sessions appear here when users connect.'}
            action={query ? <Button variant="secondary" onClick={() => setQuery('')}>Clear search</Button> : undefined}
            label="Sessions"
          />
        </div>
      ) : (
        <SortableDataTable
          rows={filtered}
          columns={columns}
          rowKey="id"
          caption="Sessions"
          emptyMessage="No sessions to show"
        />
      )}

      <Alert tone="info" title="Session revocation">
        Revoking a session twice is safe. The second attempt reports it as already revoked.
      </Alert>

      <ConfirmDialog
        open={Boolean(pending)}
        onClose={() => setPending(null)}
        onConfirm={revoke}
        title="Revoke this session?"
        confirmLabel="Revoke session"
        tone="danger"
        busy={busy}
        message={pending
          ? `${pending.userEmail || pending.id} will be disconnected now. Its WireGuard peer, firewall rules and IP lease will be removed.`
          : ''}
      />
    </>
  )
}
