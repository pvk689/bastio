import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, normalizeFailedCommand, normalizeGateway } from '../api'
import {
  Alert, Badge, Button, ConfirmDialog, EmptyState, Icon, LoadingBlock, Modal, PageHeader,
  SearchInput, TableShell, useToast,
} from '../components'
import { errorMessage, formatTime, shortID } from '../utils'

function FailedCommandsDialog({ gateway, onClose }) {
  const [items, setItems] = useState([])
  const [next, setNext] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const load = useCallback(async (before) => {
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
  }, [gateway.id])

  useEffect(() => { load(0) }, [load])

  return (
    <Modal open onClose={onClose} size="lg" title={`Failed commands — ${gateway.name}`}
      description="Dead-lettered after repeated apply failures; the agent gave up and moved on. Read-only. Raw payloads are never shown."
      footer={<Button onClick={onClose}>Close</Button>}>
      {error && <Alert tone="error" title="Could not load failed commands">{errorMessage(error)}</Alert>}
      {!error && !loading && items.length === 0 && (
        <EmptyState icon="gateways" title="No failed commands">This gateway has no dead-lettered commands.</EmptyState>
      )}
      {items.length > 0 && (
        <TableShell>
          <thead><tr>
            <th>ID</th><th>Type</th><th>Target</th><th>Error</th><th>Tries</th><th>Created</th><th>Failed</th>
          </tr></thead>
          <tbody>
            {items.map((c) => (
              <tr key={c.id}>
                <td className="num">{c.id}</td>
                <td className="mono small">{c.kind}</td>
                <td className="mono small">
                  {c.target || '—'}
                  {c.publicKey && <small className="cell-sub mono" title={c.publicKey}>{shortID(c.publicKey, 10)}</small>}
                </td>
                <td className="small">{c.lastError || <span className="muted">not recorded</span>}</td>
                <td className="num">{c.attempts}</td>
                <td>{formatTime(c.createdAt)}</td>
                <td>{formatTime(c.failedAt)}</td>
              </tr>
            ))}
          </tbody>
        </TableShell>
      )}
      {loading && <LoadingBlock label="Loading failed commands…" />}
      {!loading && next > 0 && (
        <p><Button onClick={() => load(next)}>Load more</Button></p>
      )}
    </Modal>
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

  return (
    <>
      <PageHeader title="Gateways" icon="gateways"
        description="Remote WireGuard gateways and the destination CIDRs they serve. Auto connect opts a gateway into sessions that do not name one; a gateway with active peers cannot be deleted until those sessions are revoked."
        actions={<Button icon="refresh" onClick={load} disabled={loading}>Refresh</Button>} />

      {error && <Alert tone="error" title={error.code === 'gateway_has_peers' ? 'Gateway still has peers' : 'Could not load gateways'}
        onDismiss={() => setError(null)}>{errorMessage(error)}</Alert>}

      <div className="stat-row">
        <div className="stat"><span>Registered</span><strong className="num">{gateways.length}</strong></div>
        <div className="stat"><span>Online</span><strong className="num text-ok">{online}</strong></div>
        <div className="stat"><span>Offline</span><strong className="num text-bad">{gateways.length - online}</strong></div>
        <div className="stat"><span>Failed commands</span><strong className={`num ${failedTotal > 0 ? 'text-bad' : ''}`}>{failedTotal}</strong></div>
      </div>

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search by name, region, endpoint, subnet or destination CIDR" label="Search gateways" />
        <span className="result-count">{filtered.length} of {gateways.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading gateways…" /> : (
        filtered.length === 0 ? (
          <EmptyState icon="gateways" title={query ? 'No matching gateways' : 'No gateways registered'}>
            {query ? 'Try a different search term.' : 'Sessions use the embedded local gateway until a remote gateway registers.'}
          </EmptyState>
        ) : (
          <TableShell>
            <thead><tr>
              <th>Gateway</th><th>Region</th><th>Endpoint</th><th>Subnet</th>
              <th>Destination CIDRs</th><th>Auto connect</th><th>Status</th><th>Failed</th><th>Last seen</th><th className="align-right">Actions</th>
            </tr></thead>
            <tbody>
              {filtered.map((g) => (
                <tr key={g.id} className={g.status === 'offline' ? 'row-muted' : ''}>
                  <td>
                    <strong>{g.name || shortID(g.id, 8)}</strong>
                    <small className="cell-sub mono">{g.interface || shortID(g.id, 8)}</small>
                  </td>
                  <td>{g.region || '—'}</td>
                  <td className="mono small">{g.endpoint || '—'}</td>
                  <td className="mono small">{g.subnet || '—'}</td>
                  <td className="mono small">
                    {g.destinations.length
                      ? g.destinations.map((cidr) => <div key={cidr}>{cidr}</div>)
                      : <span className="muted">none</span>}
                  </td>
                  <td>
                    <label className="checkbox" title="Clients that do not name a gateway use only auto-connect gateways">
                      <input type="checkbox" checked={g.autoConnect} disabled={toggling === g.id}
                        aria-label={`Auto connect ${g.name}`}
                        onChange={() => toggleAutoConnect(g)} />
                      <span className="checkbox-box" aria-hidden="true"><Icon name="check" size={13} /></span>
                      <span className="checkbox-text">{g.autoConnect ? 'On' : 'Off'}</span>
                    </label>
                  </td>
                  <td><Badge tone={g.status === 'online' ? 'online' : 'offline'} dot>{g.status || 'unknown'}</Badge></td>
                  <td>
                    {g.failedCommands > 0
                      ? <button type="button" className="badge-button" onClick={() => setViewing(g)}
                          aria-label={`${g.failedCommands} failed commands on ${g.name}, view`}>
                          <Badge tone="danger" dot>{g.failedCommands} failed</Badge>
                        </button>
                      : <span className="muted">0</span>}
                  </td>
                  <td>{formatTime(g.lastSeen)}</td>
                  <td className="align-right">
                    <Button size="sm" variant="danger" icon="trash" onClick={() => setPending(g)}>Delete</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableShell>
        )
      )}

      <p className="table-note"><Icon name="info" size={15} /> Clients that pass no gateway use only gateways with <strong>Auto connect</strong> enabled; a client can still select any gateway its policy reaches explicitly (<code>bastio connect --gateway NAME</code>). Destinations served only by a gateway that was not selected are dropped, never silently routed through the embedded gateway.</p>
      <p className="table-note"><Icon name="info" size={15} /> Gateways self-register from the gateway host with <code>bastiogw</code> and <code>BASTIO_GW_DESTINATIONS</code> (comma-separated CIDRs); there is no Add button here. Each session gets one profile per serving gateway; destinations no gateway declares use the embedded gateway, and a full-tunnel rule yields a single profile.</p>
      <p className="table-note"><Icon name="info" size={15} /> The subnet is the peer lease pool, not a destination. It must not overlap the server subnet or another gateway. Deleting a gateway with peers returns <code>gateway_has_peers</code>; revoke or disconnect those sessions first.</p>

      {viewing && <FailedCommandsDialog gateway={viewing} onClose={() => setViewing(null)} />}

      <ConfirmDialog open={Boolean(pending)} onClose={() => setPending(null)} onConfirm={remove}
        title="Delete this gateway?" confirmLabel="Delete gateway" tone="danger" busy={busy}
        message={pending
          ? `Remove “${pending.name}” from the control plane? This also deletes its queued commands.`
          : ''} />
    </>
  )
}
