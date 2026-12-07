import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  api, makeEmptyRule, normalizeDecision, normalizeGroup, normalizeRule, normalizeUser, ruleToPayload,
} from '../api'
import {
  Alert, Badge, Button, Checkbox, ConfirmDialog, EmptyState, Field, IconButton,
  LoadingBlock, PageHeader, Panel, SearchInput, TableShell, useToast,
} from '../components'
import { errorMessage, joinList, parseList, parsePorts, shortID } from '../utils'

const WEEKDAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
const PROTOCOLS = ['tcp', 'udp', 'icmp', 'icmpv6']

function subjectSummary(rule) {
  const users = rule.subjects?.users || []
  const groups = rule.subjects?.groups || []
  if (users.includes('*') || groups.includes('*')) return 'Everyone'
  const parts = []
  if (users.length) parts.push(`${users.length} user${users.length > 1 ? 's' : ''}`)
  if (groups.length) parts.push(`${groups.length} group${groups.length > 1 ? 's' : ''}`)
  return parts.length ? parts.join(' + ') : 'No subjects'
}

function SubjectPicker({ title, options, value, onChange }) {
  const [q, setQ] = useState('')
  const filtered = options.filter((o) => o.label.toLowerCase().includes(q.trim().toLowerCase()))
  const toggle = (id) => onChange(value.includes(id) ? value.filter((v) => v !== id) : [...value, id])
  return (
    <div className="subject-picker">
      <div className="subject-picker-head">
        <strong>{title}</strong>
        <span className="muted small">{value.length} selected</span>
      </div>
      <input className="input input-sm" type="search" placeholder={`Filter ${title.toLowerCase()}…`}
        value={q} onChange={(e) => setQ(e.target.value)} aria-label={`Filter ${title}`} />
      <div className="choice-list">
        <label className="choice-row">
          <input type="checkbox" checked={value.includes('*')} onChange={() => toggle('*')} />
          <span>Everyone (<code>*</code>)</span>
        </label>
        {filtered.map((o) => (
          <label key={o.id} className="choice-row">
            <input type="checkbox" checked={value.includes(o.id)} onChange={() => toggle(o.id)} />
            <span className="truncate" title={o.label}>{o.label}</span>
            {o.sub && <small>{o.sub}</small>}
          </label>
        ))}
        {filtered.length === 0 && <p className="muted small choice-empty">No matches</p>}
      </div>
    </div>
  )
}

function PostureEditor({ value, onChange }) {
  const entries = Object.entries(value || {})
  const set = (key, val) => {
    const next = { ...value }
    if (key === '') delete next[key]
    else next[key] = val
    onChange(next)
  }
  return (
    <div className="posture-editor">
      {entries.map(([key, val], i) => (
        <div className="posture-row" key={`${key}-${i}`}>
          <input className="input input-sm" aria-label="Posture key" placeholder="key (e.g. managed)"
            value={key} onChange={(e) => {
              const next = { ...value }
              delete next[key]
              next[e.target.value] = val
              onChange(next)
            }} />
          <input className="input input-sm" aria-label="Posture value" placeholder="value (e.g. true)"
            value={val} onChange={(e) => set(key, e.target.value)} />
          <IconButton icon="trash" variant="danger" size="sm" label={`Remove ${key}`}
            onClick={() => { const next = { ...value }; delete next[key]; onChange(next) }} />
        </div>
      ))}
      <Button size="sm" icon="plus" onClick={() => set(`key${entries.length + 1}`, '')}>Add claim</Button>
      <p className="field-hint">Claim names must match the IdP posture claims (for example <code>managed</code>, <code>os</code>, <code>min_client_version</code>).</p>
    </div>
  )
}

function RuleForm({ initial, users, groups, onSubmit, onCancel }) {
  const [rule, setRule] = useState(() => ({ ...initial, subjects: { ...initial.subjects } }))
  const [portsText, setPortsText] = useState(initial.ports.join(','))
  const [destText, setDestText] = useState(initial.destinations.join('\n'))
  const [protoText, setProtoText] = useState(initial.protocols.join(', '))
  const [error, setError] = useState('')

  const patch = (key, val) => setRule((r) => ({ ...r, [key]: val }))

  const submit = () => {
    const ports = parsePorts(portsText)
    if (ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
      setError('Ports must be numbers or ranges between 1 and 65535 (e.g. 80,443,8000-8080).')
      return
    }
    const destinations = parseList(destText)
    if (destinations.some((d) => !d.includes('/'))) {
      setError('Destinations must be CIDRs such as 10.0.0.0/8 or 0.0.0.0/0.')
      return
    }
    if (!rule.name.trim()) {
      setError('A rule name is required.')
      return
    }
    setError('')
    onSubmit({
      ...rule,
      ports,
      destinations,
      protocols: parseList(protoText),
    })
  }

  return (
    <div className="form-stack">
      {error && <Alert tone="error" title="Check this rule">{error}</Alert>}
      <div className="form-grid">
        <Field label="Name" required htmlFor="rule-name">
          <input id="rule-name" className="input" value={rule.name} autoFocus
            placeholder="Allow engineering to internal subnet"
            onChange={(e) => patch('name', e.target.value)} />
        </Field>
        <Field label="Priority" hint="Lower number = applied first. Last matching rule wins."
          htmlFor="rule-priority">
          <input id="rule-priority" className="input" type="number" step="1" value={rule.priority}
            onChange={(e) => patch('priority', Number(e.target.value))} />
        </Field>
        <Field label="Effect" htmlFor="rule-effect">
          <select id="rule-effect" className="input" value={rule.effect}
            onChange={(e) => patch('effect', e.target.value)}>
            <option value="allow">allow</option>
            <option value="deny">deny</option>
          </select>
        </Field>
        <Field label="DNS override" hint="Optional; blank uses the global DNS setting." htmlFor="rule-dns">
          <input id="rule-dns" className="input" placeholder="10.0.0.2" value={rule.dns}
            onChange={(e) => patch('dns', e.target.value)} />
        </Field>
      </div>

      <div className="check-row">
        <Checkbox label="Rule enabled" hint="Disabled rules are skipped during evaluation."
          checked={rule.enabled} onChange={(e) => patch('enabled', e.target.checked)} />
        <Checkbox label="Full tunnel" hint="Route all traffic through the VPN instead of split destinations."
          checked={rule.fullTunnel} onChange={(e) => patch('fullTunnel', e.target.checked)} />
      </div>

      <div className="form-section">
        <h3>Subjects</h3>
        <p className="section-hint">A rule with no subjects never matches. Select <code>*</code> to apply to everyone.</p>
        <div className="two-col">
          <SubjectPicker title="Users" value={rule.subjects.users} options={users.map((u) => ({
            id: u.id, label: u.email || u.displayName || u.id, sub: u.status,
          }))} onChange={(v) => patch('subjects', { ...rule.subjects, users: v })} />
          <SubjectPicker title="Groups" value={rule.subjects.groups} options={groups.map((g) => ({
            id: g.name, label: g.name, sub: g.source,
          }))} onChange={(v) => patch('subjects', { ...rule.subjects, groups: v })} />
        </div>
      </div>

      <div className="form-section">
        <h3>Scope</h3>
        <div className="form-grid">
          <Field label="Destinations" hint="One CIDR per line. Blank means any destination."
            htmlFor="rule-dest" className="span-2">
            <textarea id="rule-dest" className="input mono" rows={3}
              placeholder={'10.0.0.0/8\n192.168.1.0/24'} value={destText}
              onChange={(e) => setDestText(e.target.value)} />
          </Field>
          <Field label="Ports" hint="Blank means any port." htmlFor="rule-ports">
            <input id="rule-ports" className="input mono" placeholder="80,443,8000-8080" value={portsText}
              onChange={(e) => setPortsText(e.target.value)} />
          </Field>
          <Field label="Protocols" hint="Blank means any protocol." htmlFor="rule-protos">
            <input id="rule-protos" className="input mono" placeholder="tcp, udp" value={protoText}
              onChange={(e) => setProtoText(e.target.value)} />
          </Field>
        </div>
        <div className="chips">
          {PROTOCOLS.map((p) => (
            <button type="button" key={p} className={`chip ${parseList(protoText).includes(p) ? 'is-on' : ''}`}
              onClick={() => {
                const list = parseList(protoText)
                setProtoText((list.includes(p) ? list.filter((x) => x !== p) : [...list, p]).join(', '))
              }}>{p}</button>
          ))}
        </div>
      </div>

      <div className="form-section">
        <h3>Constraints</h3>
        <Checkbox label="Restrict by time window"
          checked={Boolean(rule.timeWindow)}
          onChange={(e) => patch('timeWindow', e.target.checked ? { start: '09:00', end: '17:00', days: [] } : null)} />
        {rule.timeWindow && (
          <div className="time-window">
            <Field label="Start" htmlFor="tw-start">
              <input id="tw-start" className="input" type="time" value={rule.timeWindow.start}
                onChange={(e) => patch('timeWindow', { ...rule.timeWindow, start: e.target.value })} />
            </Field>
            <Field label="End" htmlFor="tw-end">
              <input id="tw-end" className="input" type="time" value={rule.timeWindow.end}
                onChange={(e) => patch('timeWindow', { ...rule.timeWindow, end: e.target.value })} />
            </Field>
            <div className="days">
              <span className="field-label">Days (blank = every day)</span>
              <div className="chips">
                {WEEKDAYS.map((day) => (
                  <button type="button" key={day}
                    className={`chip ${rule.timeWindow.days.includes(day) ? 'is-on' : ''}`}
                    onClick={() => {
                      const days = rule.timeWindow.days.includes(day)
                        ? rule.timeWindow.days.filter((d) => d !== day)
                        : [...rule.timeWindow.days, day]
                      patch('timeWindow', { ...rule.timeWindow, days })
                    }}>{day}</button>
                ))}
              </div>
            </div>
          </div>
        )}
        <div className="posture-block">
          <span className="field-label">Device posture</span>
          <PostureEditor value={rule.devicePosture} onChange={(v) => patch('devicePosture', v)} />
        </div>
      </div>

      <div className="form-footer">
        <Button onClick={onCancel}>Cancel</Button>
        <Button variant="primary" icon="check" onClick={submit}>Continue</Button>
      </div>
    </div>
  )
}

function PolicyTest({ users, groups }) {
  const [form, setForm] = useState({ user_id: '', groups: [], dest: '10.0.0.1', port: 443, protocol: 'tcp', device: {} })
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const notify = useToast()

  const run = async (e) => {
    e.preventDefault()
    setBusy(true); setError(null); setResult(null)
    try {
      const body = {
        user_id: form.user_id,
        groups: form.groups,
        dest: form.dest,
        port: Number(form.port) || 0,
        protocol: form.protocol,
        device: form.device,
      }
      const data = await api.post('/admin/policy/test', body)
      setResult(normalizeDecision(data))
    } catch (err) {
      setError(err)
      notify({ tone: 'error', title: 'Policy test failed', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="form-stack">
      <p className="muted">Evaluates the current rules for a hypothetical connection. No session is created.</p>
      <form onSubmit={run} className="form-stack">
        <div className="form-grid">
          <Field label="User" htmlFor="test-user">
            <select id="test-user" className="input" value={form.user_id}
              onChange={(e) => setForm({ ...form, user_id: e.target.value })}>
              <option value="">— none —</option>
              {users.map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
            </select>
          </Field>
          <Field label="Destination IP" htmlFor="test-dest">
            <input id="test-dest" className="input mono" value={form.dest}
              onChange={(e) => setForm({ ...form, dest: e.target.value })} placeholder="10.0.0.1" />
          </Field>
          <Field label="Port" htmlFor="test-port">
            <input id="test-port" className="input" type="number" min="0" max="65535" value={form.port}
              onChange={(e) => setForm({ ...form, port: e.target.value })} />
          </Field>
          <Field label="Protocol" htmlFor="test-proto">
            <select id="test-proto" className="input" value={form.protocol}
              onChange={(e) => setForm({ ...form, protocol: e.target.value })}>
              <option value="tcp">tcp</option><option value="udp">udp</option>
              <option value="icmp">icmp</option><option value="">any</option>
            </select>
          </Field>
        </div>
        <Field label="Groups" hint="Select the groups IdP would assign to this user.">
          <div className="choice-list choice-list-inline">
            {groups.map((g) => (
              <label key={g.id} className="choice-row">
                <input type="checkbox" checked={form.groups.includes(g.name)}
                  onChange={() => setForm((f) => ({
                    ...f,
                    groups: f.groups.includes(g.name) ? f.groups.filter((x) => x !== g.name) : [...f.groups, g.name],
                  }))} />
                <span>{g.name}</span>
              </label>
            ))}
            {groups.length === 0 && <span className="muted">No groups available</span>}
          </div>
        </Field>
        <PostureEditor value={form.device} onChange={(v) => setForm({ ...form, device: v })} />
        {error && <Alert tone="error" title="Could not evaluate policy">{errorMessage(error)}</Alert>}
        <Button type="submit" variant="primary" icon="refresh" disabled={busy}>
          {busy ? 'Evaluating…' : 'Run test'}
        </Button>
      </form>

      {result && (
        <div className="test-result">
          <h3>Decision</h3>
          <div className="decision-head">
            <Badge tone={result.allowed ? 'success' : 'danger'} dot>
              {result.allowed ? 'ALLOWED' : 'DENIED'}
            </Badge>
            <span className="muted">{result.reason}</span>
          </div>
          <dl className="kv-list">
            <div className="kv"><dt>Rule ID</dt><dd className="mono">{result.ruleID || '—'}</dd></div>
            <div className="kv"><dt>Policy version</dt><dd className="mono">{result.policyVersion}</dd></div>
            <div className="kv"><dt>Destinations</dt><dd className="mono">{joinList(result.destinations, 'any')}</dd></div>
            <div className="kv"><dt>Ports</dt><dd className="mono">{joinList(result.ports, 'any')}</dd></div>
            <div className="kv"><dt>Protocols</dt><dd className="mono">{joinList(result.protocols, 'any')}</dd></div>
            <div className="kv"><dt>DNS</dt><dd className="mono">{result.dns || '—'}</dd></div>
            <div className="kv"><dt>Full tunnel</dt><dd>{result.fullTunnel ? 'yes' : 'no'}</dd></div>
          </dl>
        </div>
      )}
    </div>
  )
}

export default function Rules() {
  const notify = useToast()
  const [rules, setRules] = useState([])
  const [users, setUsers] = useState([])
  const [groups, setGroups] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [editing, setEditing] = useState(null)
  const [testing, setTesting] = useState(false)
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)
  const [query, setQuery] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [r, u, g] = await Promise.all([
        api.get('/admin/rules'), api.get('/admin/users'), api.get('/admin/groups'),
      ])
      setRules((Array.isArray(r) ? r : []).map(normalizeRule))
      setUsers((Array.isArray(u) ? u : []).map(normalizeUser))
      setGroups((Array.isArray(g) ? g : []).map(normalizeGroup))
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  const ordered = useMemo(() => {
    const q = query.trim().toLowerCase()
    const list = [...rules].sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name))
    if (!q) return list
    return list.filter((r) => [r.name, r.effect, r.id, ...r.destinations].some((v) => String(v).toLowerCase().includes(q)))
  }, [rules, query])

  const confirmCopy = () => {
    if (!pending) return ''
    if (pending.type === 'delete') return `Delete rule “${pending.rule.name}”? Active peers will be re-evaluated immediately.`
    if (pending.type === 'toggle') return pending.rule.enabled
      ? `Disable “${pending.rule.name}”? It will stop matching new connections.`
      : `Enable “${pending.rule.name}”? It will start matching connections immediately.`
    return pending.type === 'create'
      ? `Create rule “${pending.payload.name}”? Active peers will be re-evaluated immediately.`
      : `Replace rule “${pending.payload.name}”? Its full configuration will be saved.`
  }

  const confirm = async () => {
    if (!pending) return
    setBusy(true)
    try {
      if (pending.type === 'delete') {
        await api.del(`/admin/rules/${encodeURIComponent(pending.rule.id)}`)
        notify({ tone: 'success', title: 'Rule deleted', message: pending.rule.name })
      } else if (pending.type === 'create') {
        await api.post('/admin/rules', pending.payload)
        notify({ tone: 'success', title: 'Rule created', message: pending.payload.name })
        setEditing(null)
      } else if (pending.type === 'update') {
        await api.put(`/admin/rules/${encodeURIComponent(pending.rule.id)}`, pending.payload)
        notify({ tone: 'success', title: 'Rule updated', message: pending.payload.name })
        setEditing(null)
      } else if (pending.type === 'toggle') {
        const payload = ruleToPayload({ ...pending.rule, enabled: !pending.rule.enabled })
        await api.put(`/admin/rules/${encodeURIComponent(pending.rule.id)}`, payload)
        notify({
          tone: pending.rule.enabled ? 'warning' : 'success',
          title: pending.rule.enabled ? 'Rule disabled' : 'Rule enabled',
          message: pending.rule.name,
        })
      }
      setPending(null)
      await load()
    } catch (err) {
      notify({ tone: 'error', title: 'Could not save rule', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader title="Policy rules" icon="rules"
        description="Rules are evaluated in priority order. The last matching rule wins; unmatched traffic is denied by default."
        actions={<>
          <Button icon="refresh" onClick={load} disabled={loading}>Refresh</Button>
          <Button variant="secondary" icon="filter" onClick={() => setTesting(true)}>Test policy</Button>
          <Button variant="primary" icon="plus" onClick={() => setEditing(makeEmptyRule())}>New rule</Button>
        </>} />

      {error && <Alert tone="error" title="Could not load policy data" onDismiss={() => setError(null)}>{errorMessage(error)}</Alert>}

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search rules by name, effect or CIDR" label="Search rules" />
        <span className="result-count">{ordered.length} of {rules.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading rules…" /> : (
        ordered.length === 0 ? (
          <EmptyState icon="rules" title={query ? 'No matching rules' : 'No policy rules'}>
            {query ? 'Try a different search term.' : 'Create a rule to grant access. Without one, all connections are denied.'}
            {!query && <div className="empty-action"><Button variant="primary" icon="plus" onClick={() => setEditing(makeEmptyRule())}>New rule</Button></div>}
          </EmptyState>
        ) : (
          <TableShell>
            <thead><tr>
              <th>Prio</th><th>Rule</th><th>Effect</th><th>Subjects</th><th>Scope</th><th>Enabled</th>
              <th className="align-right">Actions</th>
            </tr></thead>
            <tbody>
              {ordered.map((r) => (
                <tr key={r.id} className={!r.enabled ? 'row-muted' : ''}>
                  <td><span className="priority-num">{r.priority}</span></td>
                  <td>
                    <strong>{r.name}</strong>
                    <small className="cell-sub mono">{shortID(r.id, 8)}</small>
                  </td>
                  <td><Badge tone={r.effect === 'allow' ? 'success' : 'danger'}>{r.effect}</Badge></td>
                  <td>{subjectSummary(r)}</td>
                  <td className="scope-cell">
                    <span className="mono small">{joinList(r.destinations, 'any dest')}</span>
                    <small>{joinList(r.ports, 'any port')} · {joinList(r.protocols, 'any proto')}</small>
                    {r.fullTunnel && <Badge tone="info">full tunnel</Badge>}
                  </td>
                  <td>
                    <Badge tone={r.enabled ? 'success' : 'disabled'} dot>{r.enabled ? 'on' : 'off'}</Badge>
                  </td>
                  <td>
                    <div className="row-actions">
                      <IconButton icon={r.enabled ? 'power' : 'check'} size="sm"
                        label={r.enabled ? 'Disable rule' : 'Enable rule'}
                        variant={r.enabled ? 'danger' : 'primary'}
                        onClick={() => setPending({ type: 'toggle', rule: r })} />
                      <Button size="sm" icon="check" onClick={() => setEditing(r)}>Edit</Button>
                      <IconButton icon="trash" size="sm" variant="danger" label={`Delete ${r.name}`}
                        onClick={() => setPending({ type: 'delete', rule: r })} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableShell>
        )
      )}

      <Panel open={Boolean(editing)} onClose={() => setEditing(null)}
        width="wide" title={editing?.id ? 'Edit rule' : 'New rule'}
        description={editing?.id ? shortID(editing.id, 12) : 'Define who, what and when'}>
        {editing && (
          <RuleForm initial={editing} users={users} groups={groups}
            onCancel={() => setEditing(null)}
            onSubmit={(rule) => setPending({
              type: rule.id ? 'update' : 'create',
              rule: editing,
              payload: ruleToPayload(rule),
            })} />
        )}
      </Panel>

      <Panel open={testing} onClose={() => setTesting(false)} width="wide"
        title="Test policy" description="Dry-run the current ruleset">
        <PolicyTest users={users} groups={groups} />
      </Panel>

      <ConfirmDialog open={Boolean(pending)} onClose={() => setPending(null)} onConfirm={confirm}
        title="Confirm rule change" message={confirmCopy()} busy={busy}
        confirmLabel={pending?.type === 'delete' ? 'Delete' : 'Save'}
        tone={pending?.type === 'delete' ? 'danger' : 'primary'} />
    </>
  )
}
