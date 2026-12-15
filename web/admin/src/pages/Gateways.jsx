import { useCallback, useEffect, useMemo, useState } from 'react'
import { Info, RefreshCw, Server, Trash2, TriangleAlert } from 'lucide-react'
import { api, normalizeFailedCommand, normalizeGateway } from '../api'
import {
  Button, ConfirmDialog, LoadingBlock, PageHeader, SearchInput, useLast, useToast,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Badge } from '../components/arc/badge/badge'
import { Dialog, DialogContent } from '../components/arc/dialog/dialog'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { MetricCard } from '../components/arc/metric-card/metric-card'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { Switch } from '../components/arc/switch/switch'
import { Tooltip } from '../components/arc/tooltip/tooltip'
import { errorMessage, formatTime, shortID } from '../utils'

function FailedCommandsDialog({ open, gateway, onClose }) {
  const [items, setItems] = useState([])
  const [next, setNext] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const load = useCallback(async (before) => {
    if (!gateway) return
    setLoading(true)
    setError(null)
    try {
      const qs = `limit=50${before ? `&before=${before}` : ''}`
      const data = await api.get(`/admin/gateways/${encodeURIComponent(gateway.id)}/failed-commands?${qs}`)
      const rows = (Array.isArray(data?.commands) ? data.commands : []).map(normalizeFailedCommand)
      setItems((cur) => (before ? [...cur, ...rows] : rows))
      setNext(data?.has_more ? Number(data.next_before) || 0 : 0)
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [gateway])

  useEffect(() => {
    if (open && gateway) load(0)
  }, [open, gateway, load])

  const rows = useMemo(() => items.map((c, index) => ({
    ...c,
    rowID: `${c.id ?? 'cmd'}-${index}`,
  })), [items])

  const columns = [
    {
      key: 'id',
      label: 'ID',
      numeric: true,
      render: (_value, c) => <span className="mono">{c.id ?? '-'}</span>,
    },
    {
      key: 'kind',
      label: 'Type',
      render: (_value, c) => <span className="mono small nowrap">{c.kind}</span>,
    },
    {
      key: 'target',
      label: 'Target',
      render: (_value, c) => (
        <span className="cell-copy nowrap">
          <span className="mono small">{c.target || '-'}</span>
          {c.publicKey && <small className="cell-sub mono" title={c.publicKey}>{shortID(c.publicKey, 10)}</small>}
        </span>
      ),
    },
    {
      key: 'lastError',
      label: 'Error',
      render: (_value, c) => (c.lastError || <span className="muted">Not recorded</span>),
    },
    {
      key: 'attempts',
      label: 'Tries',
      numeric: true,
      render: (_value, c) => c.attempts,
    },
    {
      key: 'createdAt',
      label: 'Created',
      render: (_value, c) => <span className="nowrap">{formatTime(c.createdAt)}</span>,
    },
    {
      key: 'failedAt',
      label: 'Failed',
      render: (_value, c) => <span className="nowrap">{formatTime(c.failedAt)}</span>,
    },
  ]

  return (
    <Dialog open={open} onOpenChange={(nextOpen) => { if (!nextOpen) onClose() }}>
      <DialogContent
        title={gateway ? `Failed commands for ${gateway.name}` : 'Failed commands'}
        description="Dead-lettered after repeated apply failures. The agent gave up and moved on. Read-only, raw payloads are never shown."
        className="dialog-wide"
      >
        {error && <Alert tone="danger" title="Could not load failed commands">{errorMessage(error)}</Alert>}
        {!error && !loading && items.length === 0 && (
          <div className="empty-wrap">
            <EmptyState
              icon={<Server size={24} strokeWidth={1.5} />}
              title="No failed commands"
              description="This gateway has no dead-lettered commands."
              label="Failed commands"
            />
          </div>
        )}
        {items.length > 0 && (
          <SortableDataTable
            rows={rows}
            columns={columns}
            rowKey="rowID"
            caption="Failed commands"
            emptyMessage="No failed commands"
          />
        )}
        {loading && items.length === 0 && <LoadingBlock label="Loading failed commands..." lines={3} />}
        <div className="dialog-actions">
          {loading && items.length > 0 && (
            <Button variant="secondary" loading onClick={() => load(next)}>Loading...</Button>
          )}
          {!loading && next > 0 && (
            <Button variant="secondary" onClick={() => load(next)}>Load more</Button>
          )}
          <Button onClick={onClose}>Close</Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

export default function Gateways() {
  const notify = useToast()
  const [gateways, setGateways] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)
  const [viewing, setViewing] = useState(null)
  const [toggling, setToggling] = useState(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.get('/admin/gateways')
      setGateways((Array.isArray(data) ? data : []).map(normalizeGateway))
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return gateways
    return gateways.filter((g) => [g.name, g.region, g.endpoint, g.subnet, g.id,
      ...g.destinations]
      .some((v) => String(v).toLowerCase().includes(q)))
  }, [gateways, query])

  const remove = async () => {
    if (!pending) return
    setBusy(true)
    try {
      await api.del(`/admin/gateways/${encodeURIComponent(pending.id)}`)
      setGateways((list) => list.filter((g) => g.id !== pending.id))
      notify({ tone: 'success', title: 'Gateway deleted', message: pending.name })
      setPending(null)
    } catch (err) {
      notify({ tone: 'error', title: 'Could not delete gateway', message: errorMessage(err) })
      if (err.code === 'gateway_has_peers') setError(err)
    } finally {
      setBusy(false)
    }
  }

  const toggleAutoConnect = async (gateway) => {
    const next = !gateway.autoConnect
    setToggling(gateway.id)
    try {
      const data = await api.put(`/admin/gateways/${encodeURIComponent(gateway.id)}`, { auto_connect: next })
      const saved = typeof data?.auto_connect === 'boolean' ? data.auto_connect : next
      setGateways((list) => list.map((g) => (g.id === gateway.id ? { ...g, autoConnect: saved } : g)))
      notify({
        tone: 'success',
        title: saved ? 'Auto connect enabled' : 'Auto connect disabled',
        message: saved
          ? `${gateway.name} is now used automatically by clients that do not name a gateway.`
          : `${gateway.name} is only used when a client selects it explicitly.`,
      })
    } catch (err) {
      notify({ tone: 'error', title: 'Could not update auto connect', message: errorMessage(err) })
    } finally {
      setToggling(null)
    }
  }

  const online = gateways.filter((g) => g.status === 'online').length
  const failedTotal = gateways.reduce((n, g) => n + g.failedCommands, 0)
  const shownViewing = useLast(viewing)

  const columns = [
    {
      key: 'name',
      label: 'Gateway',
      render: (_value, g) => (
        <span className="cell-copy">
          <strong className="nowrap">{g.name || shortID(g.id, 8)}</strong>
          <small className="cell-sub mono">
            {g.region || '-'} · {g.interface || shortID(g.id, 8)}
          </small>
        </span>
      ),
    },
    {
      key: 'endpoint',
      label: 'Endpoint',
      render: (_value, g) => <span className="mono small nowrap">{g.endpoint || '-'}</span>,
    },
    {
      key: 'networks',
      label: 'Subnet and destinations',
      sortable: false,
      render: (_value, g) => (
        <span className="cell-copy">
          <span className="mono small nowrap">{g.subnet || '-'}</span>
          <span className="cidr-list mono small">
            {g.destinations.length
              ? g.destinations.map((cidr) => <span key={cidr} className="nowrap">{cidr}</span>)
              : <span className="muted">No destinations</span>}
          </span>
        </span>
      ),
    },
    {
      key: 'autoConnect',
      label: 'Auto connect',
      render: (_value, g) => (
        <Tooltip content="Clients that do not name a gateway use only auto-connect gateways">
          <Switch
            checked={g.autoConnect}
            disabled={toggling === g.id}
            label={g.autoConnect ? 'On' : 'Off'}
            aria-label={`Auto connect ${g.name}`}
            onCheckedChange={() => toggleAutoConnect(g)}
          />
        </Tooltip>
      ),
    },
    {
      key: 'status',
      label: 'Status',
      render: (_value, g) => (
        <Badge tone={g.status === 'online' ? 'success' : 'neutral'} dot>{g.status || 'unknown'}</Badge>
      ),
    },
    {
      key: 'failedCommands',
      label: 'Failed',
      numeric: true,
      render: (_value, g) => (
        g.failedCommands > 0
          ? (
            <Button
              size="sm"
              variant="danger"
              icon={<TriangleAlert size={15} strokeWidth={1.75} />}
              aria-label={`${g.failedCommands} failed commands on ${g.name}, view`}
              onClick={() => setViewing(g)}
            >
              {g.failedCommands} failed
            </Button>
          )
          : <span className="muted">0 failed</span>
      ),
    },
    {
      key: 'lastSeen',
      label: 'Last seen',
      render: (_value, g) => <span className="nowrap">{formatTime(g.lastSeen)}</span>,
    },
    {
      key: 'actions',
      label: 'Actions',
      sortable: false,
      render: (_value, g) => (
        <div className="row-actions">
          <Button
            size="sm"
            variant="danger"
            icon={<Trash2 size={15} strokeWidth={1.75} />}
            onClick={() => setPending(g)}
          >
            Delete
          </Button>
        </div>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title="Gateways"
        description="Remote WireGuard gateways and the destination CIDRs they serve. Auto connect opts a gateway into sessions that do not name one; a gateway with active peers cannot be deleted until those sessions are revoked."
        actions={(
          <Button icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={load} disabled={loading}>
            Refresh
          </Button>
        )}
      />

      {error && (
        <Alert
          tone="danger"
          title={error.code === 'gateway_has_peers' ? 'Gateway still has peers' : 'Could not load gateways'}
          onDismiss={() => setError(null)}
        >
          {errorMessage(error)}
        </Alert>
      )}

      <div className="metric-grid">
        <MetricCard label="Registered" value={gateways.length} context="Known gateways" />
        <MetricCard label="Online" value={online} context="Reporting heartbeats" />
        <MetricCard label="Offline" value={gateways.length - online} context="Not reporting" />
        <MetricCard label="Failed commands" value={failedTotal} context="Dead-lettered queue items" />
      </div>

      <div className="toolbar">
        <SearchInput
          value={query}
          onChange={setQuery}
          placeholder="Search by name, region, endpoint, subnet or destination CIDR"
          label="Search gateways"
        />
        <span className="result-count">{filtered.length} of {gateways.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading gateways..." lines={4} /> : filtered.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<Server size={24} strokeWidth={1.5} />}
            title={query ? 'No matching gateways' : 'No gateways registered'}
            description={query
              ? 'Try a different search term.'
              : 'Sessions use the embedded local gateway until a remote gateway registers.'}
            action={query ? <Button variant="secondary" onClick={() => setQuery('')}>Clear search</Button> : undefined}
            label="Gateways"
          />
        </div>
      ) : (
        <SortableDataTable
          rows={filtered}
          columns={columns}
          rowKey="id"
          caption="Gateways"
          defaultSort={{ key: 'name', direction: 'asc' }}
          emptyMessage="No gateways to show"
        />
      )}

      <div className="table-notes">
        <p className="table-note">
          <Info size={15} strokeWidth={1.75} aria-hidden="true" />
          <span>
            Clients that pass no gateway use only gateways with <strong>Auto connect</strong> enabled;
            a client can still select any gateway its policy reaches explicitly
            (<code>bastio connect --gateway NAME</code>). Destinations served only by a gateway that
            was not selected are dropped, never silently routed through the embedded gateway.
          </span>
        </p>
        <p className="table-note">
          <Info size={15} strokeWidth={1.75} aria-hidden="true" />
          <span>
            Gateways self-register from the gateway host with <code>bastiogw</code> and
            {' '}<code>BASTIO_GW_DESTINATIONS</code> (comma-separated CIDRs); there is no Add button
            here. Each session gets one profile per serving gateway; destinations no gateway declares
            use the embedded gateway, and a full-tunnel rule yields a single profile.
          </span>
        </p>
        <p className="table-note">
          <Info size={15} strokeWidth={1.75} aria-hidden="true" />
          <span>
            The subnet is the peer lease pool, not a destination. It must not overlap the server
            subnet or another gateway. Deleting a gateway with peers returns
            {' '}<code>gateway_has_peers</code>; revoke or disconnect those sessions first.
          </span>
        </p>
      </div>

      <FailedCommandsDialog
        open={Boolean(viewing)}
        gateway={shownViewing}
        onClose={() => setViewing(null)}
      />

      <ConfirmDialog
        open={Boolean(pending)}
        onClose={() => setPending(null)}
        onConfirm={remove}
        title="Delete this gateway?"
        confirmLabel="Delete gateway"
        tone="danger"
        busy={busy}
        message={pending
          ? `Remove "${pending.name}" from the control plane? This also deletes its queued commands.`
          : ''}
      />
    </>
  )
}
