import { useCallback, useEffect, useRef, useState } from 'react'
import { Activity, RefreshCw, Server, ShieldCheck, Users } from 'lucide-react'
import { api } from '../api'
import { Button, PageHeader } from '../components'
import { Alert } from '../components/arc/alert/alert'
import { MetricCard } from '../components/arc/metric-card/metric-card'
import { errorMessage } from '../utils'

const REFRESH_MS = 30_000

export default function Dashboard() {
  const [snapshot, setSnapshot] = useState(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState(null)
  const busy = useRef(false)
  const alive = useRef(true)
  const sequence = useRef(0)
  const load = useCallback(async () => {
    if (busy.current) return
    busy.current = true
    if (alive.current) setRefreshing(true)
    const requestID = ++sequence.current
    setError(null)
    try {
      const data = await api.get('/admin/dashboard')
      if (alive.current && requestID === sequence.current) setSnapshot(data)
    } catch (err) {
      if (alive.current && requestID === sequence.current) setError(err)
    } finally {
      if (requestID === sequence.current) {
        busy.current = false
        if (alive.current) { setLoading(false); setRefreshing(false) }
      }
    }
  }, [])

  useEffect(() => {
    alive.current = true
    load()
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') load()
    }, REFRESH_MS)
    const onVisible = () => { if (document.visibilityState === 'visible') load() }
    document.addEventListener('visibilitychange', onVisible)
    return () => { alive.current = false; sequence.current++; busy.current = false; window.clearInterval(timer); document.removeEventListener('visibilitychange', onVisible) }
  }, [load])

  const users = snapshot?.users || {}
  const sessions = snapshot?.sessions || {}
  const gateways = snapshot?.gateways || { total: 0, healthy: 0, stale: 0, offline: 0, failed_commands: 0 }
  return <>
      <PageHeader title="Dashboard" description="A current overview of Bastio access and gateway health."
      actions={<Button icon={<RefreshCw size={16} />} onClick={load} disabled={refreshing} aria-busy={refreshing}>{refreshing ? 'Refreshing…' : 'Refresh'}</Button>} />
    {error && <Alert tone="danger" title={snapshot ? 'Dashboard may be out of date' : 'Could not load dashboard'}>
      {errorMessage(error)} <button className="dashboard-link" onClick={load}>Try again</button>
    </Alert>}
    {!snapshot && loading && <p role="status">Loading dashboard snapshot…</p>}
    {snapshot && <>
      <p className="dashboard-snapshot">Snapshot · {new Date(snapshot.snapshot_at).toLocaleString()}</p>
      <div className="metric-grid">
        <MetricCard label="Users" value={users.total || 0} context={`${users.active || 0} active · ${users.disabled || 0} disabled`} />
        <MetricCard label="Active sessions" value={sessions.active || 0} context={`${sessions.peers || 0} peers across gateways`} />
        <MetricCard label="Enabled rules" value={snapshot.rules?.enabled || 0} context="Policy rules currently in effect" />
        <MetricCard label="Healthy gateways" value={gateways.healthy || 0} context={`${gateways.total || 0} registered · ${gateways.stale || 0} stale · ${gateways.offline || 0} offline`} />
        <MetricCard label="Failed commands" value={gateways.failed_commands || 0} context="Gateway commands requiring attention" />
      </div>
      <nav className="dashboard-actions" aria-label="Dashboard links">
        <a href="#/users"><Users size={16} /> Users</a>
        <a href="#/sessions"><Activity size={16} /> Sessions</a>
        <a href="#/gateways"><Server size={16} /> Gateway fleet</a>
        <a href="#/rules"><ShieldCheck size={16} /> Policy rules</a>
      </nav>
    </>}
  </>
}
