import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, normalizeAudit } from '../api'
import {
  Alert, Badge, Button, EmptyState, LoadingBlock, PageHeader, SearchInput, TableShell,
} from '../components'
import { errorMessage, formatTime, shortID } from '../utils'

const LIMITS = [50, 100, 200, 500]
const QUICK_ACTIONS = ['rule.create', 'rule.update', 'rule.delete', 'user.status', 'group.members.set', 'session.revoke']

function toneFor(action) {
  if (action.includes('.delete') || action.includes('.revoke') || action === 'user.status') return 'warning'
  if (action.includes('.create') || action.includes('members')) return 'success'
  return 'info'
}

function prettyMetadata(raw) {
  if (raw === undefined || raw === null || raw === '') return '—'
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

  const filtered = useMemo(() => events, [events])

  return (
    <>
      <PageHeader title="Audit log" icon="audit"
        description="The control plane records every admin change and who made it."
        actions={<Button icon="refresh" onClick={load} disabled={loading}>Refresh</Button>} />

      {error && <Alert tone="error" title="Could not load audit events" onDismiss={() => setError(null)}>{errorMessage(error)}</Alert>}

      <div className="toolbar toolbar-wrap">
        <SearchInput value={action} onChange={setAction}
          placeholder="Filter by exact action (e.g. rule.create)" label="Filter audit actions" />
        <label className="inline-field">
          <span>Limit</span>
          <select className="input input-sm" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
            {LIMITS.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
        <Button variant="primary" icon="filter" onClick={load}>Apply</Button>
      </div>

      <div className="chips chips-filter">
        {QUICK_ACTIONS.map((a) => (
          <button type="button" key={a} className={`chip ${action === a ? 'is-on' : ''}`}
            onClick={() => setAction(action === a ? '' : a)}>{a}</button>
        ))}
      </div>

      {loading ? <LoadingBlock label="Loading audit events…" /> : (
        filtered.length === 0 ? (
          <EmptyState icon="audit" title="No audit events">
            {action ? 'No events match this action.' : 'Administrative changes will appear here.'}
          </EmptyState>
        ) : (
          <TableShell>
            <thead><tr>
              <th>When</th><th>Action</th><th>Actor</th><th>Target</th><th>Details</th>
            </tr></thead>
            <tbody>
              {filtered.map((e) => (
                <tr key={`${e.id}-${e.createdAt}`}>
                  <td className="nowrap">{formatTime(e.createdAt)}</td>
                  <td><Badge tone={toneFor(e.action)}>{e.action}</Badge></td>
                  <td className="mono small">{e.actor ? shortID(e.actor, 12) : '—'}</td>
                  <td className="mono small truncate" title={e.target}>{e.target ? shortID(e.target, 16) : '—'}</td>
                  <td>
                    <button type="button" className="link-button"
                      onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
                      {expanded === e.id ? 'Hide' : 'Show'}
                    </button>
                    {expanded === e.id && (
                      <pre className="metadata mono">{prettyMetadata(e.metadata)}</pre>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </TableShell>
        )
      )}
      <p className="table-note">Showing the {filtered.length} most recent {filtered.length === 1 ? 'event' : 'events'}, newest first.</p>
    </>
  )
}
