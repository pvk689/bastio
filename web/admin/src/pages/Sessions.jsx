import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, normalizeSession } from '../api'
import {
  Alert, Badge, Button, ConfirmDialog, EmptyState, Icon, LoadingBlock, PageHeader,
  SearchInput, TableShell, useToast,
} from '../components'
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

  return (
    <>
      <PageHeader title="Sessions" icon="sessions"
        description="Active and recent Bastio sessions. Revoking one tears down its peer and releases the IP lease immediately."
        actions={<Button icon="refresh" onClick={load} disabled={loading}>Refresh</Button>} />

      {error && <Alert tone="error" title="Could not load sessions" onDismiss={() => setError(null)}>{errorMessage(error)}</Alert>}

      <div className="stat-row">
        <div className="stat"><span>Shown</span><strong className="num">{sessions.length}</strong></div>
        <div className="stat"><span>Active</span><strong className="num text-ok">{active}</strong></div>
        <div className="stat"><span>Revoked</span><strong className="num text-bad">{sessions.length - active}</strong></div>
      </div>

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search by user, IP or session ID" label="Search sessions" />
        <label className="inline-field">
          <span>Limit</span>
          <select className="input input-sm" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
            {LIMITS.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
      </div>

      {loading ? <LoadingBlock label="Loading sessions…" /> : (
        filtered.length === 0 ? (
          <EmptyState icon="sessions" title={query ? 'No matching sessions' : 'No sessions'}>
            {query ? 'Try a different search term.' : 'Sessions appear here when users connect.'}
          </EmptyState>
        ) : (
          <TableShell>
            <thead><tr>
              <th>User</th><th>Assigned IP</th><th>Issued</th><th>Expires</th>
              <th>Policy v</th><th>State</th><th className="align-right">Actions</th>
            </tr></thead>
            <tbody>
              {filtered.map((s) => (
                <tr key={s.id} className={s.revoked ? 'row-muted' : ''}>
                  <td>
                    <strong>{s.userEmail || shortID(s.userID, 8)}</strong>
                    <small className="cell-sub mono">{shortID(s.id, 8)}</small>
                  </td>
                  <td className="mono">{s.peerIP || '—'}</td>
                  <td>{formatTime(s.issuedAt)}</td>
                  <td>{formatTime(s.expiresAt)}</td>
                  <td className="num">{s.policyVersion || '—'}</td>
                  <td>
                    <Badge tone={s.revoked ? 'disabled' : 'success'} dot>
                      {s.revoked ? 'revoked' : 'active'}
                    </Badge>
                  </td>
                  <td className="align-right">
                    <Button size="sm" variant="danger" icon="power" disabled={s.revoked}
                      onClick={() => setPending(s)}>
                      Revoke
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableShell>
        )
      )}

      <p className="table-note"><Icon name="info" size={15} /> Revoking a session twice is safe; the second attempt reports it as already revoked.</p>

      <ConfirmDialog open={Boolean(pending)} onClose={() => setPending(null)} onConfirm={revoke}
        title="Revoke this session?" confirmLabel="Revoke session" tone="danger" busy={busy}
        message={pending
          ? `${pending.userEmail || pending.id} will be disconnected now. Its WireGuard peer, firewall rules and IP lease will be removed.`
          : ''} />
    </>
  )
}
