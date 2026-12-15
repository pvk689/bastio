import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Check, Pencil, Plus, Power, PowerOff, RefreshCw, ShieldCheck, Trash2,
} from 'lucide-react'
import {
  api, makeEmptyRule, normalizeDecision, normalizeGroup, normalizeRule, normalizeUser, ruleToPayload,
} from '../api'
import {
  Button, ConfirmDialog, IconButton, KeyValue, LoadingBlock, PageHeader, SearchInput,
  useLast, useToast,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Badge } from '../components/arc/badge/badge'
import { Checkbox } from '../components/arc/checkbox/checkbox'
import { Drawer, DrawerContent } from '../components/arc/drawer/drawer'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { FormField } from '../components/arc/form-field/form-field'
import { Input } from '../components/arc/input/input'
import { NumberField } from '../components/arc/number-field/number-field'
import { SearchField } from '../components/arc/search-field/search-field'
import { Select } from '../components/arc/select/select'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/arc/tabs/tabs'
import { Textarea } from '../components/arc/textarea/textarea'
import { ToggleGroup, ToggleGroupItem } from '../components/arc/toggle-group/toggle-group'
import { errorMessage, joinList, notifyWarnings, parseList, parsePorts, shortID } from '../utils'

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
    <div className="subject-group">
      <div className="subject-head">
        <strong>{title}</strong>
        <span className="muted small">{value.length} selected</span>
      </div>
      <SearchField
        label={`Filter ${title.toLowerCase()}`}
        placeholder="Search"
        value={q}
        onValueChange={setQ}
      />
      <div className="choice-list">
        <Checkbox label="Everyone (*)" checked={value.includes('*')} onCheckedChange={() => toggle('*')} />
        {filtered.map((o) => (
          <Checkbox
            key={o.id}
            label={o.label}
            description={o.sub}
            checked={value.includes(o.id)}
            onCheckedChange={() => toggle(o.id)}
          />
        ))}
        {filtered.length === 0 && <p className="muted small choice-empty">No matches</p>}
      </div>
    </div>
  )
}

function PostureEditor({ value, onChange, allowAdd = true, hint }) {
  const entries = Object.entries(value || {})
  const removeAt = (index) => {
    const next = {}
    entries.forEach(([k, v], i) => {
      if (i !== index) next[k] = v
    })
    onChange(next)
  }
  const updateAt = (index, nextKey, nextVal) => {
    const next = {}
    entries.forEach(([k, v], i) => {
      if (i === index) next[nextKey] = nextVal
      else next[k] = v
    })
    onChange(next)
  }
  const add = () => {
    let n = entries.length + 1
    let key = `key${n}`
    while (Object.prototype.hasOwnProperty.call(value || {}, key)) {
      n += 1
      key = `key${n}`
    }
    onChange({ ...(value || {}), [key]: '' })
  }
  return (
    <div className="posture-editor">
      {entries.map(([key, val], i) => (
        <div className="posture-row" key={i}>
          <Input
            label={`Claim ${i + 1} name`}
            placeholder={allowAdd ? 'managed' : undefined}
            value={key}
            disabled={!allowAdd}
            onChange={(e) => updateAt(i, e.target.value, val)}
          />
          <Input
            label={`Claim ${i + 1} value`}
            placeholder={allowAdd ? 'true' : undefined}
            value={val}
            disabled={!allowAdd}
            onChange={(e) => updateAt(i, key, e.target.value)}
          />
          <IconButton
            icon={<Trash2 size={16} strokeWidth={1.75} />}
            label={`Remove claim ${i + 1}`}
            tooltip={allowAdd ? 'Remove claim' : 'Remove legacy claim'}
            variant="danger"
            onClick={() => removeAt(i)}
          />
        </div>
      ))}
      {allowAdd && (
        <div className="posture-add">
          <Button size="sm" icon={<Plus size={15} strokeWidth={1.75} />} onClick={add}>Add claim</Button>
        </div>
      )}
      <p className="field-note">
        {hint || 'Device posture claims are legacy and not issued by Google. Use them only to test how an older rule behaves.'}
      </p>
    </div>
  )
}

function RuleForm({ initial, users, groups, onSubmit, onCancel }) {
  const [rule, setRule] = useState(() => ({
    ...initial,
    subjects: {
      users: [...(initial.subjects?.users || [])],
      groups: [...(initial.subjects?.groups || [])],
    },
  }))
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
    if (Object.keys(rule.devicePosture || {}).length > 0) {
      setError('Device posture is not supported. Remove all legacy device posture claims before saving this rule.')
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
      {error && <Alert tone="danger" title="Check this rule">{error}</Alert>}

      <div className="form-grid">
        <Input
          label="Name"
          value={rule.name}
          autoFocus
          placeholder="Allow engineering to internal subnet"
          onChange={(e) => patch('name', e.target.value)}
        />
        <NumberField
          label="Priority"
          value={Number(rule.priority) || 0}
          onValueChange={(value) => patch('priority', value)}
          min={-1000000000}
          max={1000000000}
          limitHint={false}
          description="Lower number is evaluated first. Last matching rule wins."
        />
        <Select
          label="Effect"
          value={rule.effect}
          onValueChange={(value) => patch('effect', value)}
          options={[{ value: 'allow', label: 'allow' }, { value: 'deny', label: 'deny' }]}
        />
        <Input
          label="DNS override"
          placeholder="10.0.0.2"
          value={rule.dns}
          description="Optional. Blank uses the global DNS setting."
          onChange={(e) => patch('dns', e.target.value)}
        />
      </div>

      <div className="check-row">
        <Checkbox
          label="Rule enabled"
          description="Disabled rules are skipped during evaluation."
          checked={rule.enabled}
          onCheckedChange={(value) => patch('enabled', value === true)}
        />
        <Checkbox
          label="Full tunnel"
          description="Route all traffic through the VPN instead of split destinations."
          checked={rule.fullTunnel}
          onCheckedChange={(value) => patch('fullTunnel', value === true)}
        />
      </div>

      <section className="form-section">
        <h2 className="section-title">Subjects</h2>
        <p className="section-hint">
          A rule with no subjects never matches. Select <code>*</code> to apply to everyone.
        </p>
        <div className="two-col">
          <SubjectPicker
            title="Users"
            value={rule.subjects.users}
            options={users.map((u) => ({
              id: u.id, label: u.email || u.displayName || u.id, sub: u.status,
            }))}
            onChange={(v) => patch('subjects', { ...rule.subjects, users: v })}
          />
          <SubjectPicker
            title="Groups"
            value={rule.subjects.groups}
            options={groups.map((g) => ({
              id: g.name, label: g.name, sub: g.source,
            }))}
            onChange={(v) => patch('subjects', { ...rule.subjects, groups: v })}
          />
        </div>
      </section>

      <section className="form-section">
        <h2 className="section-title">Scope</h2>
        <div className="form-grid">
          <div className="span-2">
            <Textarea
              label="Destinations"
              description="One CIDR per line. Blank means any destination."
              className="mono-input"
              rows={3}
              placeholder={'10.0.0.0/8\n192.168.1.0/24'}
              value={destText}
              onChange={(e) => setDestText(e.target.value)}
            />
          </div>
          <Input
            label="Ports"
            description="Blank means any port."
            className="mono-input"
            placeholder="80,443,8000-8080"
            value={portsText}
            onChange={(e) => setPortsText(e.target.value)}
          />
          <Input
            label="Protocols"
            description="Blank means any protocol."
            className="mono-input"
            placeholder="tcp, udp"
            value={protoText}
            onChange={(e) => setProtoText(e.target.value)}
          />
        </div>
        <div className="toggle-block">
          <span className="field-legend">Common protocols</span>
          <ToggleGroup
            type="multiple"
            label="Common protocols"
            size="sm"
            value={parseList(protoText)}
            onValueChange={(list) => setProtoText(list.join(', '))}
          >
            {PROTOCOLS.map((p) => (
              <ToggleGroupItem key={p} value={p}>{p}</ToggleGroupItem>
            ))}
          </ToggleGroup>
        </div>
      </section>

      <section className="form-section">
        <h2 className="section-title">Constraints</h2>
        <Checkbox
          label="Restrict by time window"
          checked={Boolean(rule.timeWindow)}
          onCheckedChange={(checked) => patch('timeWindow', checked === true ? { start: '09:00', end: '17:00', days: [] } : null)}
        />
        {rule.timeWindow && (
          <div className="time-window">
            <FormField label="Start">
              <input
                type="time"
                value={rule.timeWindow.start}
                onChange={(e) => patch('timeWindow', { ...rule.timeWindow, start: e.target.value })}
              />
            </FormField>
            <FormField label="End">
              <input
                type="time"
                value={rule.timeWindow.end}
                onChange={(e) => patch('timeWindow', { ...rule.timeWindow, end: e.target.value })}
              />
            </FormField>
            <div className="days span-2">
              <span className="field-legend">Days (blank = every day)</span>
              <ToggleGroup
                type="multiple"
                label="Days"
                size="sm"
                value={rule.timeWindow.days}
                onValueChange={(days) => patch('timeWindow', { ...rule.timeWindow, days })}
              >
                {WEEKDAYS.map((day) => (
                  <ToggleGroupItem key={day} value={day}>{day}</ToggleGroupItem>
                ))}
              </ToggleGroup>
            </div>
          </div>
        )}
        <div className="posture-block">
          <span className="field-legend">Device posture</span>
          {Object.keys(rule.devicePosture || {}).length > 0 && (
            <div className="posture-warning">
              <Alert tone="warning" title="Remove legacy posture claims to save">
                Google does not issue device posture claims and the control plane rejects rules with device_posture values. Remove every legacy claim below before saving this rule.
              </Alert>
            </div>
          )}
          <PostureEditor
            value={rule.devicePosture}
            onChange={(v) => patch('devicePosture', v)}
            allowAdd={false}
            hint="Device posture is not supported: Google does not issue posture claims, and the control plane rejects rules with device_posture values. Legacy claims are read-only; remove every claim before saving."
          />
        </div>
      </section>

      <div className="form-footer">
        <Button variant="secondary" onClick={onCancel}>Cancel</Button>
        <Button variant="primary" icon={<Check size={16} strokeWidth={1.75} />} onClick={submit}>
          Continue
        </Button>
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
        protocol: form.protocol === 'any' ? '' : form.protocol,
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

  const userOptions = [
    { value: '__none__', label: 'No user' },
    ...users.map((u) => ({ value: u.id, label: u.email || u.displayName || u.id })),
  ]

  return (
    <div className="form-stack">
      <p className="section-hint">Evaluates the current rules for a hypothetical connection. No session is created.</p>
      <form onSubmit={run} className="form-stack">
        <div className="form-grid">
          <FormField label="User">
            <Select
              label=""
              placeholder="No user"
              options={userOptions}
              value={form.user_id || '__none__'}
              onValueChange={(value) => setForm({ ...form, user_id: value === '__none__' ? '' : value })}
            />
          </FormField>
          <Input
            label="Destination IP"
            className="mono-input"
            value={form.dest}
            placeholder="10.0.0.1"
            onChange={(e) => setForm({ ...form, dest: e.target.value })}
          />
          <NumberField
            label="Port"
            value={Number(form.port) || 0}
            min={0}
            max={65535}
            limitHint={false}
            onValueChange={(value) => setForm({ ...form, port: value })}
          />
          <FormField label="Protocol">
            <Select
              label=""
              options={[
                { value: 'tcp', label: 'tcp' },
                { value: 'udp', label: 'udp' },
                { value: 'icmp', label: 'icmp' },
                { value: 'any', label: 'any' },
              ]}
              value={form.protocol}
              onValueChange={(value) => setForm({ ...form, protocol: value })}
            />
          </FormField>
        </div>

        <fieldset className="field-group">
          <legend>Groups</legend>
          <p className="field-hint">Select the groups this user belongs to.</p>
          <div className="checkbox-row">
            {groups.map((g) => (
              <Checkbox
                key={g.id}
                label={g.name}
                checked={form.groups.includes(g.name)}
                onCheckedChange={() => setForm((f) => ({
                  ...f,
                  groups: f.groups.includes(g.name) ? f.groups.filter((x) => x !== g.name) : [...f.groups, g.name],
                }))}
              />
            ))}
            {groups.length === 0 && <span className="muted small">No groups available</span>}
          </div>
        </fieldset>

        <div className="posture-block">
          <span className="field-legend">Device posture</span>
          <PostureEditor value={form.device} onChange={(v) => setForm({ ...form, device: v })} />
        </div>

        {error && <Alert tone="danger" title="Could not evaluate policy">{errorMessage(error)}</Alert>}

        <div className="form-footer">
          <Button type="submit" variant="primary" icon={<RefreshCw size={16} strokeWidth={1.75} />} loading={busy}>
            {busy ? 'Evaluating...' : 'Run test'}
          </Button>
        </div>
      </form>

      {result && (
        <div className="result-panel">
          <h2 className="section-title">Decision</h2>
          <div className="decision-head">
            <Badge tone={result.allowed ? 'success' : 'danger'} dot>
              {result.allowed ? 'Allowed' : 'Denied'}
            </Badge>
            <span className="muted">{result.reason}</span>
          </div>
          <dl className="kv-list">
            <KeyValue k="Rule ID" v={result.ruleID || '-'} mono />
            <KeyValue k="Policy version" v={result.policyVersion} mono />
            <KeyValue k="Destinations" v={joinList(result.destinations, 'any')} mono />
            <KeyValue k="Ports" v={joinList(result.ports, 'any')} mono />
            <KeyValue k="Protocols" v={joinList(result.protocols, 'any')} mono />
            <KeyValue k="DNS" v={result.dns || '-'} mono />
            <KeyValue k="Full tunnel" v={result.fullTunnel ? 'yes' : 'no'} />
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
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)
  const [query, setQuery] = useState('')
  const formCounter = useRef(0)

  const openRuleForm = (rule) => {
    formCounter.current += 1
    setEditing({ ...rule, formKey: formCounter.current })
  }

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

  const rows = useMemo(() => ordered.map((r) => ({
    ...r,
    subjectsSummary: subjectSummary(r),
    destinationsText: joinList(r.destinations, 'any destination'),
    portsText: joinList(r.ports, 'any port'),
    protocolsText: joinList(r.protocols, 'any protocol'),
  })), [ordered])

  const confirmCopy = () => {
    if (!pending) return ''
    if (pending.type === 'delete') return `Delete rule "${pending.rule.name}"? Active peers will be re-evaluated immediately.`
    if (pending.type === 'toggle') return pending.rule.enabled
      ? `Disable "${pending.rule.name}"? It stops matching immediately and active peers are re-evaluated.`
      : `Enable "${pending.rule.name}"? It starts matching immediately and active peers are re-evaluated.`
    return pending.type === 'create'
      ? `Create rule "${pending.payload.name}"? Active peers will be re-evaluated immediately.`
      : `Replace rule "${pending.payload.name}"? Its full configuration will be saved and active peers will be re-evaluated.`
  }

  const confirm = async () => {
    if (!pending) return
    setBusy(true)
    try {
      if (pending.type === 'delete') {
        const res = await api.del(`/admin/rules/${encodeURIComponent(pending.rule.id)}`)
        notify({ tone: 'success', title: 'Rule deleted', message: pending.rule.name })
        notifyWarnings(notify, res)
      } else if (pending.type === 'create') {
        const res = await api.post('/admin/rules', pending.payload)
        notify({ tone: 'success', title: 'Rule created', message: pending.payload.name })
        notifyWarnings(notify, res)
        setEditing(null)
      } else if (pending.type === 'update') {
        const res = await api.put(`/admin/rules/${encodeURIComponent(pending.rule.id)}`, pending.payload)
        notify({ tone: 'success', title: 'Rule updated', message: pending.payload.name })
        notifyWarnings(notify, res)
        setEditing(null)
      } else if (pending.type === 'toggle') {
        const payload = ruleToPayload({ ...pending.rule, enabled: !pending.rule.enabled })
        const res = await api.put(`/admin/rules/${encodeURIComponent(pending.rule.id)}`, payload)
        notify({
          tone: pending.rule.enabled ? 'warning' : 'success',
          title: pending.rule.enabled ? 'Rule disabled' : 'Rule enabled',
          message: pending.rule.name,
        })
        notifyWarnings(notify, res)
      }
      setPending(null)
      await load()
    } catch (err) {
      notify({ tone: 'error', title: 'Could not save rule', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  const shownRule = useLast(editing)

  const columns = [
    {
      key: 'priority',
      label: 'Priority',
      numeric: true,
      render: (_value, r) => <span className="priority">{r.priority}</span>,
    },
    {
      key: 'name',
      label: 'Rule',
      render: (_value, r) => (
        <span className="cell-copy">
          <strong className="nowrap">{r.name}</strong>
          <small className="cell-sub mono">{shortID(r.id, 8)}</small>
        </span>
      ),
    },
    {
      key: 'effect',
      label: 'Effect',
      render: (_value, r) => <Badge tone={r.effect === 'allow' ? 'success' : 'danger'}>{r.effect}</Badge>,
    },
    {
      key: 'subjectsSummary',
      label: 'Subjects',
      render: (_value, r) => <span>{r.subjectsSummary}</span>,
    },
    {
      key: 'scopeSummary',
      label: 'Scope',
      sortable: false,
      render: (_value, r) => (
        <span className="scope-cell">
          <span className="scope-line mono small" title={r.destinationsText}>{r.destinationsText}</span>
          <small>{r.portsText} · {r.protocolsText}</small>
          {r.fullTunnel && <Badge tone="info" size="sm">full tunnel</Badge>}
        </span>
      ),
    },
    {
      key: 'enabled',
      label: 'Enabled',
      render: (_value, r) => (
        <Badge tone={r.enabled ? 'success' : 'neutral'} dot>{r.enabled ? 'on' : 'off'}</Badge>
      ),
    },
    {
      key: 'actions',
      label: 'Actions',
      sortable: false,
      render: (_value, r) => (
        <div className="row-actions">
          <Button
            size="sm"
            variant={r.enabled ? 'danger' : 'secondary'}
            icon={r.enabled ? <PowerOff size={15} strokeWidth={1.75} /> : <Power size={15} strokeWidth={1.75} />}
            aria-label={`${r.enabled ? 'Disable' : 'Enable'} rule ${r.name}`}
            onClick={() => setPending({ type: 'toggle', rule: r })}
          >
            {r.enabled ? 'Disable' : 'Enable'}
          </Button>
          <Button
            size="sm"
            icon={<Pencil size={15} strokeWidth={1.75} />}
            aria-label={`Edit rule ${r.name}`}
            onClick={() => openRuleForm(r)}
          >
            Edit
          </Button>
          <Button
            size="sm"
            variant="danger"
            icon={<Trash2 size={15} strokeWidth={1.75} />}
            aria-label={`Delete rule ${r.name}`}
            onClick={() => setPending({ type: 'delete', rule: r })}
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
        title="Policy rules"
        description="Rules are evaluated in priority order. The last matching rule wins; at equal priority deny wins. Unmatched traffic is denied by default."
        actions={(
          <>
            <Button icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={load} disabled={loading}>
              Refresh
            </Button>
            <Button
              variant="primary"
              icon={<Plus size={16} strokeWidth={1.75} />}
              onClick={() => openRuleForm(makeEmptyRule())}
            >
              New rule
            </Button>
          </>
        )}
      />

      {error && (
        <Alert tone="danger" title="Could not load policy data" onDismiss={() => setError(null)}>
          {errorMessage(error)}
        </Alert>
      )}

      <Tabs defaultValue="rules">
        <TabsList aria-label="Policy rules views">
          <TabsTrigger value="rules">Rules</TabsTrigger>
          <TabsTrigger value="test">Test policy</TabsTrigger>
        </TabsList>

        <TabsContent value="rules" className="tabs-content-stack">
          <div className="toolbar">
            <SearchInput
              value={query}
              onChange={setQuery}
              placeholder="Search rules by name, effect or CIDR"
              label="Search rules"
            />
            <span className="result-count">{ordered.length} of {rules.length}</span>
          </div>

          {loading ? <LoadingBlock label="Loading rules..." lines={4} /> : ordered.length === 0 ? (
            <div className="empty-wrap">
              <EmptyState
                icon={<ShieldCheck size={24} strokeWidth={1.5} />}
                title={query ? 'No matching rules' : 'No policy rules'}
                description={query
                  ? 'Try a different search term.'
                  : 'Create a rule to grant access. Without one, all connections are denied.'}
                action={query
                  ? <Button variant="secondary" onClick={() => setQuery('')}>Clear search</Button>
                  : <Button variant="primary" icon={<Plus size={16} strokeWidth={1.75} />} onClick={() => openRuleForm(makeEmptyRule())}>New rule</Button>}
                label="Policy rules"
              />
            </div>
          ) : (
            <SortableDataTable
              rows={rows}
              columns={columns}
              rowKey="id"
              caption="Policy rules"
              defaultSort={{ key: 'priority', direction: 'asc' }}
              emptyMessage="No rules to show"
            />
          )}
        </TabsContent>

        <TabsContent value="test" className="tabs-content-stack">
          <PolicyTest users={users} groups={groups} />
        </TabsContent>
      </Tabs>

      <Drawer open={Boolean(editing)} onOpenChange={(open) => { if (!open) setEditing(null) }}>
        {shownRule && (
          <DrawerContent
            title={shownRule.id ? 'Edit rule' : 'New rule'}
            description={shownRule.id ? shortID(shownRule.id, 12) : 'Define who, what and when'}
            className="drawer-wide"
          >
            <RuleForm
              key={shownRule.formKey || shownRule.id || 'new'}
              initial={shownRule}
              users={users}
              groups={groups}
              onCancel={() => setEditing(null)}
              onSubmit={(rule) => setPending({
                type: rule.id ? 'update' : 'create',
                rule: editing,
                payload: ruleToPayload(rule),
              })}
            />
          </DrawerContent>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(pending)}
        onClose={() => setPending(null)}
        onConfirm={confirm}
        title="Confirm rule change"
        message={confirmCopy()}
        busy={busy}
        confirmLabel={pending?.type === 'delete' ? 'Delete' : 'Save'}
        tone={pending?.type === 'delete' ? 'danger' : 'primary'}
      />
    </>
  )
}
