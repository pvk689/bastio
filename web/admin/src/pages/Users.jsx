import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, normalizeUser } from '../api'
import {
  Alert, Badge, Button, ConfirmDialog, EmptyState, Icon,
  KeyValue, LoadingBlock, PageHeader, Panel, SearchInput, TableShell, useToast,
} from '../components'
import { errorMessage, initials, shortID } from '../utils'

export default function Users() {
  const notify = useToast()
  const [users, setUsers] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [detailID, setDetailID] = useState('')
  const [detail, setDetail] = useState(null)
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.get('/admin/users')
      setUsers((Array.isArray(data) ? data : []).map(normalizeUser))
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  useEffect(() => {
    if (!detailID) { setDetail(null); return }
    let active = true
    setDetail(null)
    api.get(`/admin/users/${encodeURIComponent(detailID)}`)
      .then((d) => { if (active) setDetail(normalizeUser(d)) })
      .catch((err) => { if (active) notify({ tone: 'error', title: 'Could not load user', message: errorMessage(err) }) })
    return () => { active = false }
  }, [detailID, notify])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return users
    return users.filter((u) => [u.email, u.displayName, u.id].some((v) => v.toLowerCase().includes(q)))
  }, [users, query])

  const confirmToggle = async () => {
    if (!pending) return
    setBusy(true)
    try {
      const res = await api.put(`/admin/users/${encodeURIComponent(pending.user.id)}`, { status: pending.status })
      const status = res?.status || pending.status
      setUsers((list) => list.map((u) => u.id === pending.user.id ? { ...u, status } : u))
      if (detail?.id === pending.user.id) setDetail((d) => (d ? { ...d, status } : d))
      notify({
        tone: status === 'disabled' ? 'warning' : 'success',
        title: status === 'disabled' ? 'User disabled' : 'User enabled',
        message: status === 'disabled'
          ? `Sessions revoked: ${res?.sessions_revoked ?? 0}.`
          : `${pending.user.email} can connect again.`,
      })
      setPending(null)
    } catch (err) {
      notify({ tone: 'error', title: 'Could not update user', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  const activeCount = users.filter((u) => u.status === 'active').length

  return (
    <>
      <PageHeader title="Users" icon="users"
        description="Identities known to the control plane. Disabling a user revokes their sessions immediately."
        actions={<Button icon="refresh" onClick={load} disabled={loading}>Refresh</Button>} />

      {error && <Alert tone="error" title="Could not load users" onDismiss={() => setError(null)}>{errorMessage(error)}</Alert>}

      <div className="stat-row">
        <div className="stat"><span>Total users</span><strong className="num">{users.length}</strong></div>
        <div className="stat"><span>Active</span><strong className="num text-ok">{activeCount}</strong></div>
        <div className="stat"><span>Disabled</span><strong className="num text-bad">{users.length - activeCount}</strong></div>
      </div>

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search by email, name or ID" label="Search users" />
        <span className="result-count">{filtered.length} of {users.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading users…" /> : (
        filtered.length === 0 ? (
          <EmptyState icon="users" title={query ? 'No matching users' : 'No users yet'}>
            {query ? 'Try a different search term.' : 'Users appear here after their first successful login.'}
          </EmptyState>
        ) : (
          <TableShell>
            <thead><tr>
              <th>User</th><th>Status</th><th>User ID</th><th className="align-right">Actions</th>
            </tr></thead>
            <tbody>
              {filtered.map((u) => (
                <tr key={u.id}>
                  <td>
                    <button type="button" className="cell-user" onClick={() => setDetailID(u.id)}>
                      <span className="avatar avatar-sm">{initials(u.displayName || u.email)}</span>
                      <span>
                        <strong>{u.displayName || u.email || 'Unknown'}</strong>
                        <small>{u.displayName ? u.email : '—'}</small>
                      </span>
                    </button>
                  </td>
                  <td><Badge tone={u.status === 'active' ? 'success' : 'disabled'} dot>{u.status}</Badge></td>
                  <td className="mono muted truncate" title={u.id}>{shortID(u.id, 12)}</td>
                  <td className="align-right">
                    <Button size="sm" variant={u.status === 'active' ? 'danger' : 'primary'}
                      icon={u.status === 'active' ? 'power' : 'check'}
                      onClick={() => setPending({ user: u, status: u.status === 'active' ? 'disabled' : 'active' })}>
                      {u.status === 'active' ? 'Disable' : 'Enable'}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableShell>
        )
      )}

      <Panel open={Boolean(detailID)} onClose={() => setDetailID('')}
        title="User details" description={detail?.email || 'Loading…'}>
        {!detail ? <LoadingBlock label="Loading user…" /> : (
          <dl className="kv-list">
            <KeyValue k="Email" v={detail.email} />
            <KeyValue k="Display name" v={detail.displayName || '—'} />
            <KeyValue k="Status" v={<Badge tone={detail.status === 'active' ? 'success' : 'disabled'} dot>{detail.status}</Badge>} />
            <KeyValue k="User ID" v={detail.id} mono />
            <KeyValue k="Device posture" v="Trusted IdP claims only; client headers are ignored." />
          </dl>
        )}
        {detail && (
          <div className="panel-callout">
            <Icon name="info" size={17} />
            <span>Disabling revokes every active session and removes its peer. Group membership sourced from the IdP is refreshed on the next login.</span>
          </div>
        )}
      </Panel>

      <ConfirmDialog
        open={Boolean(pending)} onClose={() => setPending(null)} onConfirm={confirmToggle}
        title={pending?.status === 'disabled' ? 'Disable this user?' : 'Enable this user?'}
        confirmLabel={pending?.status === 'disabled' ? 'Disable user' : 'Enable user'}
        tone={pending?.status === 'disabled' ? 'danger' : 'primary'}
        busy={busy}
        message={pending
          ? pending.status === 'disabled'
            ? `${pending.user.email} will lose access immediately. All of their active sessions, peers and IP leases will be revoked.`
            : `${pending.user.email} will be able to start new sessions again.`
          : ''}
      />
    </>
  )
}
