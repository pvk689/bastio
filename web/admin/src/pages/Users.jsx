import { useCallback, useEffect, useMemo, useState } from 'react'
import { Check, Power, RefreshCw, UserRound } from 'lucide-react'
import { api, normalizeUser } from '../api'
import {
  Button, ConfirmDialog, KeyValue, LoadingBlock, PageHeader, SearchInput, useToast,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Avatar } from '../components/arc/avatar/avatar'
import { Badge } from '../components/arc/badge/badge'
import { Drawer, DrawerContent } from '../components/arc/drawer/drawer'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { MetricCard } from '../components/arc/metric-card/metric-card'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { errorMessage, notifyWarnings, shortID } from '../utils'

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
    if (!detailID) return undefined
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

  const rows = useMemo(() => filtered.map((u) => ({
    ...u,
    name: u.displayName || u.email || 'Unknown',
  })), [filtered])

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
      notifyWarnings(notify, res)
      setPending(null)
    } catch (err) {
      notify({ tone: 'error', title: 'Could not update user', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  const activeCount = users.filter((u) => u.status === 'active').length
  const shownDetail = detail && (detailID === '' || detail.id === detailID) ? detail : null

  const columns = [
    {
      key: 'name',
      label: 'User',
      render: (_value, u) => (
        <button type="button" className="cell-button" onClick={() => setDetailID(u.id)}>
          <Avatar name={u.name} size="sm" />
          <span className="cell-copy">
            <strong className="cell-name">{u.name}</strong>
            <small className="cell-sub">{u.displayName ? u.email : '-'}</small>
          </span>
        </button>
      ),
    },
    {
      key: 'status',
      label: 'Status',
      render: (_value, u) => (
        <Badge tone={u.status === 'active' ? 'success' : 'neutral'} dot>{u.status}</Badge>
      ),
    },
    {
      key: 'id',
      label: 'User ID',
      render: (_value, u) => <span className="mono muted truncate" title={u.id}>{shortID(u.id, 12)}</span>,
    },
    {
      key: 'actions',
      label: 'Actions',
      sortable: false,
      render: (_value, u) => (
        <div className="row-actions">
          <Button
            size="sm"
            variant={u.status === 'active' ? 'danger' : 'secondary'}
            icon={u.status === 'active' ? <Power size={15} strokeWidth={1.75} /> : <Check size={15} strokeWidth={1.75} />}
            aria-label={`${u.status === 'active' ? 'Disable' : 'Enable'} user ${u.email || u.name}`}
            onClick={() => setPending({ user: u, status: u.status === 'active' ? 'disabled' : 'active' })}
          >
            {u.status === 'active' ? 'Disable' : 'Enable'}
          </Button>
        </div>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title="Users"
        description="Identities known to the control plane. Disabling a user revokes their sessions immediately."
        actions={(
          <Button icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={load} disabled={loading}>
            Refresh
          </Button>
        )}
      />

      {error && (
        <Alert tone="danger" title="Could not load users" onDismiss={() => setError(null)}>
          {errorMessage(error)}
        </Alert>
      )}

      <div className="metric-grid">
        <MetricCard label="Total users" value={users.length} context="Known identities" />
        <MetricCard label="Active" value={activeCount} context="Can start sessions" />
        <MetricCard label="Disabled" value={users.length - activeCount} context="Blocked from connecting" />
      </div>

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search by email, name or ID" label="Search users" />
        <span className="result-count">{filtered.length} of {users.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading users..." lines={4} /> : filtered.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<UserRound size={24} strokeWidth={1.5} />}
            title={query ? 'No matching users' : 'No users yet'}
            description={query ? 'Try a different search term.' : 'Users appear here after their first successful login.'}
            action={query ? <Button variant="secondary" onClick={() => setQuery('')}>Clear search</Button> : undefined}
            label="Users"
          />
        </div>
      ) : (
        <SortableDataTable
          rows={rows}
          columns={columns}
          rowKey="id"
          caption="Users"
          defaultSort={{ key: 'name', direction: 'asc' }}
          emptyMessage="No users to show"
        />
      )}

      <Drawer open={Boolean(detailID)} onOpenChange={(open) => { if (!open) setDetailID('') }}>
        <DrawerContent title="User details" description={shownDetail?.email || undefined}>
          {!shownDetail ? <LoadingBlock label="Loading user..." lines={3} /> : (
            <>
              <div className="detail-identity">
                <Avatar name={shownDetail.displayName || shownDetail.email || 'Unknown'} size="lg" />
                <div className="cell-copy">
                  <strong>{shownDetail.displayName || shownDetail.email || 'Unknown'}</strong>
                  <span className="muted small">{shownDetail.email}</span>
                </div>
              </div>
              <dl className="kv-list">
                <KeyValue k="Email" v={shownDetail.email} />
                <KeyValue k="Display name" v={shownDetail.displayName || '-'} />
                <KeyValue k="Status" v={<Badge tone={shownDetail.status === 'active' ? 'success' : 'neutral'} dot>{shownDetail.status}</Badge>} />
                <KeyValue k="User ID" v={shownDetail.id} mono />
                <KeyValue k="Device posture" v="Google does not provide device posture claims; client headers are ignored." />
              </dl>
              <div className="detail-note">
                <Alert tone="info" title="Access changes apply now">
                  Disabling revokes every active session and removes its peer. Group membership is managed on the Groups page.
                </Alert>
              </div>
            </>
          )}
        </DrawerContent>
      </Drawer>

      <ConfirmDialog
        open={Boolean(pending)}
        onClose={() => setPending(null)}
        onConfirm={confirmToggle}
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
