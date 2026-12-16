import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Eye, Filter, RefreshCw, ScrollText } from 'lucide-react'
import { api, normalizeAudit } from '../api'
import {
  Button, KeyValue, LoadingBlock, PageHeader, SearchInput, useLast,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Badge } from '../components/arc/badge/badge'
import { Drawer, DrawerContent } from '../components/arc/drawer/drawer'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { Input } from '../components/arc/input/input'
import { MetricCard } from '../components/arc/metric-card/metric-card'
import { Select } from '../components/arc/select/select'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { errorMessage, formatFullTime, formatTime, shortID } from '../utils'

const LIMITS = [50, 100, 200, 500]
const QUICK_ACTIONS = ['auth.login', 'rule.create', 'rule.update', 'rule.delete', 'user.status', 'group.members.set', 'session.revoke']
const EMPTY_FILTERS = { action: '', actor: '', target: '', outcome: '', from: '', to: '' }
const SUMMARY_KEYS = ['context', 'reason', 'status', 'result', 'auto_connect', 'sessions_revoked', 'profiles', 'gateway', 'via']

function toneFor(action) {
  if (action === 'auth.login') return 'info'
  if (action.includes('.delete') || action.includes('.revoke') || action === 'user.status') return 'warning'
  if (action.includes('.create') || action.includes('members')) return 'success'
  return 'info'
}

function parseMetadata(raw) {
  if (raw === undefined || raw === null || raw === '') return {}
  if (typeof raw === 'object') return Array.isArray(raw) ? { value: raw } : raw
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed
      return { value: parsed }
    } catch {
      return { raw }
    }
  }
  return { value: raw }
}

function prettyMetadata(raw) {
  if (raw === undefined || raw === null || raw === '') return '-'
  if (typeof raw === 'string') {
    try { return JSON.stringify(JSON.parse(raw), null, 2) } catch { return raw }
  }
  try { return JSON.stringify(raw, null, 2) } catch { return String(raw) }
}

function formatMetaValue(value) {
  if (value === null || value === undefined) return '-'
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  if (Array.isArray(value)) return value.length ? value.join(', ') : '[]'
  if (typeof value === 'object') {
    try { return JSON.stringify(value, null, 2) } catch { return String(value) }
  }
  return String(value)
}

function summarizeMetadata(meta) {
  const parts = []
  for (const key of SUMMARY_KEYS) {
    if (meta[key] !== undefined && meta[key] !== null && meta[key] !== '') {
      const text = Array.isArray(meta[key]) ? meta[key].join(', ') : String(meta[key])
      parts.push(`${key}: ${text}`)
    }
  }
  if (parts.length) return parts.slice(0, 3).join(' · ')
  const keys = Object.keys(meta)
  return keys.length ? keys.slice(0, 3).join(', ') : ''
}

function outcomeOf(meta) {
  if (meta.outcome === 'success' || meta.outcome === 'failure') return meta.outcome
  if (typeof meta.result === 'string' && meta.result) return meta.result
  return 'Completed'
}

function outcomeTone(outcome) {
  if (outcome === 'failure') return 'danger'
  if (outcome === 'success') return 'success'
  if (outcome === 'already_revoked') return 'info'
  if (outcome === 'revoked') return 'success'
  return 'neutral'
}

function hasMoreFromResponse(response, list, limit) {
  const header = response?.headers?.get?.('X-Audit-Has-More')
  if (header === 'true') return true
  if (header === 'false') return false
  // Backward compatibility with older servers that do not send the header.
  return list.length > 0 && list.length === limit
}

function AuditDetail({ event }) {
  const meta = event.meta || {}
  const entries = Object.entries(meta)
  const actorSource = event.action === 'auth.login'
    ? meta.context === 'cli'
      ? 'CLI login'
      : meta.context === 'ui'
        ? 'Admin UI login'
        : 'Unknown login context'
    : meta.via === 'admin_jwt'
      ? 'Admin console (JWT)'
      : event.actorSystem
        ? 'Unknown source'
        : 'Client session'
  return (
    <div className="drawer-stack">
      <div className="detail-identity">
        <div className="cell-copy">
          <strong>{event.action}</strong>
          <span className="muted small">Event #{event.id ?? '-'}</span>
        </div>
        <span className="detail-badges">
          <Badge tone={toneFor(event.action)}>{event.action}</Badge>
          <Badge tone={outcomeTone(event.outcome)}>{event.outcome}</Badge>
        </span>
      </div>

      <dl className="kv-list">
        <KeyValue k="Timestamp" v={(
          <span>
            {formatFullTime(event.createdAt)}
            {event.createdAt && <span className="cell-sub mono">{String(event.createdAt)}</span>}
          </span>
        )} />
        <KeyValue k="Actor" v={(
          <span>
            {event.actorLabel}
            {event.actorSub && <span className="cell-sub">{event.actorSub}</span>}
            {event.actorDeleted && <span className="cell-sub">User record no longer exists.</span>}
            {event.actorSystem && <span className="cell-sub">No actor was recorded for this event.</span>}
          </span>
        )} />
        <KeyValue k="Actor ID" v={event.actor || 'Not recorded'} mono={Boolean(event.actor)} />
        <KeyValue k="Actor source" v={actorSource} />
        <KeyValue k="Target" v={event.target || '-'} mono />
        {meta.source_ip && <KeyValue k="Source IP" v={meta.source_ip} mono />}
        {meta.user_agent && <KeyValue k="User agent" v={meta.user_agent} />}
        {meta.via && <KeyValue k="Via" v={meta.via} mono />}
        <KeyValue k="Outcome" v={<Badge tone={outcomeTone(event.outcome)} dot>{event.outcome}</Badge>} />
        {typeof meta.reason === 'string' && <KeyValue k="Reason" v={meta.reason} mono />}
      </dl>

      <section className="detail-section" aria-label="Metadata">
        <h3 className="section-title">Metadata</h3>
        {entries.length ? (
          <dl className="kv-list">
            {entries.map(([key, value]) => (
              <KeyValue key={key} k={key} v={formatMetaValue(value)} mono={typeof value !== 'boolean'} />
            ))}
          </dl>
        ) : (
          <p className="muted small">No metadata was recorded for this event.</p>
        )}
      </section>

      <section className="detail-section" aria-label="Raw metadata JSON">
        <h3 className="section-title">Raw JSON</h3>
        <pre className="metadata mono">{prettyMetadata(event.metadata)}</pre>
      </section>
    </div>
  )
}

export default function Audit() {
  const [events, setEvents] = useState([])
  const [draft, setDraft] = useState(EMPTY_FILTERS)
  const [applied, setApplied] = useState(EMPTY_FILTERS)
  const [limit, setLimit] = useState(50)
  const [loading, setLoading] = useState(true)
  const [loadingMore, setLoadingMore] = useState(false)
  const [hasMore, setHasMore] = useState(false)
  const [error, setError] = useState(null)
  const [detail, setDetail] = useState(null)
  const requestSeq = useRef(0)

  const buildParams = useCallback((filters, before) => {
    const params = new URLSearchParams({ limit: String(limit) })
    const action = filters.action.trim()
    const actor = filters.actor.trim()
    const target = filters.target.trim()
    const outcome = filters.outcome.trim()
    if (action) params.set('action', action)
    if (actor) params.set('actor', actor)
    if (target) params.set('target', target)
    if (outcome) params.set('outcome', outcome)
    if (filters.from) {
      const d = new Date(`${filters.from}T00:00:00`)
      if (!Number.isNaN(d.getTime())) params.set('from', d.toISOString())
    }
    if (filters.to) {
      const d = new Date(`${filters.to}T23:59:59.999`)
      if (!Number.isNaN(d.getTime())) params.set('to', d.toISOString())
    }
    if (before) params.set('before', String(before))
    return params
  }, [limit])

  const load = useCallback(async () => {
    const seq = ++requestSeq.current
    setLoading(true)
    setLoadingMore(false)
    setError(null)
    try {
      const response = await api.getWithResponse(`/admin/audit?${buildParams(applied)}`)
      if (seq !== requestSeq.current) return
      const data = response?.data
      const list = (Array.isArray(data) ? data : []).map(normalizeAudit)
      setEvents(list)
      setHasMore(hasMoreFromResponse(response, list, limit))
    } catch (err) {
      if (seq === requestSeq.current) setError(err)
    } finally {
      if (seq === requestSeq.current) setLoading(false)
    }
  }, [applied, buildParams, limit])

  useEffect(() => { load() }, [load])
  useEffect(() => () => { requestSeq.current += 1 }, [])

  const loadMore = async () => {
    if (!hasMore || loadingMore || !events.length) return
    const lastID = events[events.length - 1]?.id
    if (lastID === undefined || lastID === null || lastID === '') return
    const seq = ++requestSeq.current
    setLoadingMore(true)
    setError(null)
    try {
      const response = await api.getWithResponse(`/admin/audit?${buildParams(applied, lastID)}`)
      if (seq !== requestSeq.current) return
      const data = response?.data
      const incoming = (Array.isArray(data) ? data : []).map(normalizeAudit)
      setEvents((prev) => {
        const seen = new Set(prev.map((e) => String(e.id ?? '')))
        const merged = [...prev]
        for (const event of incoming) {
          const key = String(event.id ?? '')
          if (!key || !seen.has(key)) {
            seen.add(key)
            merged.push(event)
          }
        }
        return merged
      })
      setHasMore(hasMoreFromResponse(response, incoming, limit))
    } catch (err) {
      if (seq === requestSeq.current) setError(err)
    } finally {
      if (seq === requestSeq.current) setLoadingMore(false)
    }
  }

  const applyDraft = () => {
    setApplied({ ...draft })
  }

  const applyQuickAction = (action) => {
    // Quick actions only change the action filter on the applied query; unsaved
    // actor/target/date drafts are not pulled in until the user clicks Apply.
    const nextAction = applied.action === action ? '' : action
    setDraft((d) => ({ ...d, action: nextAction }))
    setApplied((prev) => ({ ...prev, action: nextAction }))
  }

  const clearFilters = () => {
    setDraft(EMPTY_FILTERS)
    setApplied(EMPTY_FILTERS)
  }

  const activeFilters = useMemo(() => (
    Object.values(applied).filter((value) => value.trim()).length
  ), [applied])

  const rows = useMemo(() => events.map((e, index) => {
    const meta = parseMetadata(e.metadata)
    const hasUser = Boolean(e.actorName || e.actorEmail)
    const actorDeleted = Boolean(e.actor) && !hasUser
    const actorSystem = !e.actor
    const actorLabel = actorSystem
      ? 'Unknown actor'
      : actorDeleted
        ? 'Deleted user'
        : e.actorName || e.actorEmail
    const actorSub = actorSystem
      ? 'Actor unavailable'
      : actorDeleted
        ? shortID(e.actor, 12)
        : e.actorName && e.actorEmail
          ? e.actorEmail
          : e.actorEmail && e.actor
            ? e.actor
            : ''
    return {
      ...e,
      rowID: e.id !== undefined && e.id !== null && e.id !== ''
        ? `id:${String(e.id)}`
        : `index:${index}:${String(e.createdAt ?? '')}`,
      meta,
      actorLabel,
      actorSub,
      actorDeleted,
      actorSystem,
      outcome: outcomeOf(meta),
      outcomeReason: typeof meta.reason === 'string' ? meta.reason : '',
      admin: meta.via === 'admin_jwt',
      summary: summarizeMetadata(meta),
    }
  }), [events])

  const adminCount = rows.filter((e) => e.admin).length
  const actorCount = new Set(rows.filter((e) => e.actor).map((e) => e.actor)).size
  const limitOptions = LIMITS.map((n) => ({ value: String(n), label: String(n) }))
  const shownDetail = useLast(detail)

  const columns = [
    {
      key: 'createdAt',
      label: 'When',
      width: 170,
      render: (_value, e) => (
        <span className="nowrap" title={formatFullTime(e.createdAt)}>{formatTime(e.createdAt)}</span>
      ),
    },
    {
      key: 'action',
      label: 'Action',
      width: 140,
      render: (_value, e) => <Badge tone={toneFor(e.action)}>{e.action}</Badge>,
    },
    {
      key: 'actorLabel',
      label: 'Actor',
      width: 200,
      render: (_value, e) => (
        <span className="cell-copy">
          <strong className="cell-name">{e.actorLabel}</strong>
          {e.actorSub && <small className="cell-sub">{e.actorSub}</small>}
        </span>
      ),
    },
    {
      key: 'target',
      label: 'Target',
      width: 160,
      render: (_value, e) => (
        <span className="mono small truncate" title={e.target}>{e.target ? shortID(e.target, 16) : '-'}</span>
      ),
    },
    {
      key: 'outcome',
      label: 'Outcome',
      width: 118,
      render: (_value, e) => <Badge tone={outcomeTone(e.outcome)} dot>{e.outcome}</Badge>,
    },
    {
      key: 'details',
      label: 'Details',
      sortable: false,
      width: 250,
      render: (_value, e) => (
        <span className="details-cell">
          {e.summary && <span className="cell-sub details-summary">{e.summary}</span>}
          <Button
            size="sm"
            variant="ghost"
            icon={<Eye size={15} strokeWidth={1.75} aria-hidden="true" />}
            onClick={() => setDetail(e)}
            aria-label={`Details for ${e.action}`}
            title={`View audit details for ${e.action}`}
          >
            Details
          </Button>
        </span>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title="Audit log"
        description="The control plane records admin changes and session lifecycle events with actor, target, source and metadata."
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

      <div className="metric-grid">
        <MetricCard label="Loaded events" value={rows.length} context="Newest first" />
        <MetricCard label="Admin actions" value={adminCount} context="Via admin JWT" />
        <MetricCard label="Actors" value={actorCount} context="Distinct users in view" />
      </div>

      <div className="filter-bar">
        <div className="filter-bar-main">
          <SearchInput
            value={draft.action}
            onChange={(value) => setDraft((d) => ({ ...d, action: value }))}
            placeholder="Exact action, e.g. rule.create"
            label="Filter by action"
          />
        </div>
        <div className="filter-field">
          <Input
            label="Actor"
            placeholder="Email, name or ID"
            value={draft.actor}
            onChange={(event) => setDraft((d) => ({ ...d, actor: event.target.value }))}
          />
        </div>
        <div className="filter-field">
          <Select
            label="Outcome"
            value={draft.outcome || 'any'}
            onValueChange={(value) => setDraft((d) => ({ ...d, outcome: value === 'any' ? '' : value }))}
            options={[{ value: 'any', label: 'Any outcome' }, { value: 'success', label: 'Success' }, { value: 'failure', label: 'Failure' }]}
          />
        </div>
        <div className="filter-field">
          <Input
            label="Target"
            placeholder="Target ID or name"
            value={draft.target}
            onChange={(event) => setDraft((d) => ({ ...d, target: event.target.value }))}
          />
        </div>
        <div className="filter-field filter-date">
          <Input
            label="From"
            type="date"
            value={draft.from}
            onChange={(event) => setDraft((d) => ({ ...d, from: event.target.value }))}
          />
        </div>
        <div className="filter-field filter-date">
          <Input
            label="To"
            type="date"
            value={draft.to}
            onChange={(event) => setDraft((d) => ({ ...d, to: event.target.value }))}
          />
        </div>
        <div className="filter-actions">
          <div className="toolbar-select">
            <Select
              label="Limit"
              value={String(limit)}
              onValueChange={(value) => setLimit(Number(value))}
              options={limitOptions}
            />
          </div>
          <Button icon={<Filter size={16} strokeWidth={1.75} />} onClick={applyDraft} disabled={loading}>
            Apply
          </Button>
        </div>
      </div>

      <div className="filter-row" role="group" aria-label="Quick action filters">
        {QUICK_ACTIONS.map((a) => (
          <Button
            key={a}
            size="sm"
            variant={applied.action === a ? 'primary' : 'secondary'}
            className="filter-chip"
            onClick={() => applyQuickAction(a)}
          >
            {a}
          </Button>
        ))}
        {activeFilters > 0 && (
          <Button size="sm" variant="ghost" onClick={clearFilters}>Clear filters</Button>
        )}
      </div>

      {loading ? <LoadingBlock label="Loading audit events..." lines={4} /> : rows.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<ScrollText size={24} strokeWidth={1.5} />}
            title="No audit events"
            description={activeFilters > 0 ? 'No events match these filters.' : 'Administrative changes will appear here.'}
            action={activeFilters > 0 ? <Button variant="secondary" onClick={clearFilters}>Clear filters</Button> : undefined}
            label="Audit log"
          />
        </div>
      ) : (
        <>
          <SortableDataTable
            rows={rows}
            columns={columns}
            rowKey="rowID"
            caption="Audit events"
            defaultSort={{ key: 'createdAt', direction: 'desc' }}
            emptyMessage="No audit events to show"
          />
          {hasMore && (
            <div className="table-actions">
              <Button variant="secondary" loading={loadingMore} onClick={loadMore}>
                {loadingMore ? 'Loading...' : 'Load older events'}
              </Button>
            </div>
          )}
        </>
      )}

      <p className="table-note">
        Showing {rows.length} loaded {rows.length === 1 ? 'event' : 'events'}, newest first.
        {hasMore ? ' More matching events are available.' : ' End of the matching log.'}
      </p>

      <Drawer open={Boolean(detail)} onOpenChange={(open) => { if (!open) setDetail(null) }}>
        <DrawerContent
          title="Audit event"
          description={shownDetail ? `${shownDetail.action} · #${shownDetail.id ?? '-'}` : undefined}
          className="drawer-wide"
        >
          {shownDetail && <AuditDetail event={shownDetail} />}
        </DrawerContent>
      </Drawer>
    </>
  )
}
