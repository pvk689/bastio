import { useCallback, useEffect, useMemo, useState } from 'react'
import { Filter, RefreshCw, ScrollText } from 'lucide-react'
import { api, normalizeAudit } from '../api'
import {
  Button, LoadingBlock, PageHeader, SearchInput,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Badge } from '../components/arc/badge/badge'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { Select } from '../components/arc/select/select'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { errorMessage, formatTime, shortID } from '../utils'

const LIMITS = [50, 100, 200, 500]
const QUICK_ACTIONS = ['rule.create', 'rule.update', 'rule.delete', 'user.status', 'group.members.set', 'session.revoke']

function toneFor(action) {
  if (action.includes('.delete') || action.includes('.revoke') || action === 'user.status') return 'warning'
  if (action.includes('.create') || action.includes('members')) return 'success'
  return 'info'
}

function prettyMetadata(raw) {
  if (raw === undefined || raw === null || raw === '') return '-'
  if (typeof raw === 'string') {
    try { return JSON.stringify(JSON.parse(raw), null, 2) } catch { return raw }
  }
  try { return JSON.stringify(raw, null, 2) } catch { return String(raw) }
}

export default function Audit() {
  const [events, setEvents] = useState([])
  const [action, setAction] = useState('')
  const [limit, setLimit] = useState(50)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [expanded, setExpanded] = useState(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const params = new URLSearchParams({ limit: String(limit) })
      if (action.trim()) params.set('action', action.trim())
      const data = await api.get(`/admin/audit?${params}`)
      setEvents((Array.isArray(data) ? data : []).map(normalizeAudit))
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [action, limit])

  useEffect(() => { load() }, [load])

  const rows = useMemo(() => events.map((e, index) => ({
    ...e,
    rowID: e.id !== undefined && e.id !== null && e.id !== ''
      ? `id:${String(e.id)}`
      : `index:${index}:${String(e.createdAt ?? '')}`,
  })), [events])

  const limitOptions = LIMITS.map((n) => ({ value: String(n), label: String(n) }))

  const columns = [
    {
      key: 'createdAt',
      label: 'When',
      render: (_value, e) => <span className="nowrap">{formatTime(e.createdAt)}</span>,
    },
    {
      key: 'action',
      label: 'Action',
      render: (_value, e) => <Badge tone={toneFor(e.action)}>{e.action}</Badge>,
    },
    {
      key: 'actor',
      label: 'Actor',
      render: (_value, e) => <span className="mono small">{e.actor ? shortID(e.actor, 12) : '-'}</span>,
    },
    {
      key: 'target',
      label: 'Target',
      render: (_value, e) => (
        <span className="mono small truncate" title={e.target}>{e.target ? shortID(e.target, 16) : '-'}</span>
      ),
    },
    {
      key: 'details',
      label: 'Details',
      sortable: false,
      render: (_value, e) => (
        <span className="details-cell">
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setExpanded(expanded === e.rowID ? null : e.rowID)}
            aria-expanded={expanded === e.rowID}
          >
            {expanded === e.rowID ? 'Hide details' : 'Show details'}
          </Button>
          {expanded === e.rowID && (
            <pre className="metadata mono">{prettyMetadata(e.metadata)}</pre>
          )}
        </span>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title="Audit log"
        description="The control plane records every admin change and who made it."
        actions={(
          <Button icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={load} disabled={loading}>
            Refresh
          </Button>
        )}
      />

      {error && (
        <Alert tone="danger" title="Could not load audit events" onDismiss={() => setError(null)}>
          {errorMessage(error)}
        </Alert>
      )}

      <div className="toolbar">
        <SearchInput
          value={action}
          onChange={setAction}
          placeholder="Exact action, for example rule.create"
          label="Filter by action"
        />
        <div className="toolbar-select">
          <Select
            label="Limit"
            value={String(limit)}
            onValueChange={(value) => setLimit(Number(value))}
            options={limitOptions}
          />
        </div>
        <Button icon={<Filter size={16} strokeWidth={1.75} />} onClick={load} disabled={loading}>
          Apply
        </Button>
      </div>

      <div className="filter-row" role="group" aria-label="Quick action filters">
        {QUICK_ACTIONS.map((a) => (
          <Button
            key={a}
            size="sm"
            variant={action === a ? 'primary' : 'secondary'}
            className="filter-chip"
            onClick={() => setAction(action === a ? '' : a)}
          >
            {a}
          </Button>
        ))}
      </div>

      {loading ? <LoadingBlock label="Loading audit events..." lines={4} /> : events.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<ScrollText size={24} strokeWidth={1.5} />}
            title="No audit events"
            description={action ? 'No events match this action.' : 'Administrative changes will appear here.'}
            action={action ? <Button variant="secondary" onClick={() => setAction('')}>Clear filter</Button> : undefined}
            label="Audit log"
          />
        </div>
      ) : (
        <SortableDataTable
          rows={rows}
          columns={columns}
          rowKey="rowID"
          caption="Audit events"
          emptyMessage="No audit events to show"
        />
      )}

      <p className="table-note">
        Showing the {events.length} most recent {events.length === 1 ? 'event' : 'events'}, newest first.
      </p>
    </>
  )
}
