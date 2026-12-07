import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, normalizeGroup, normalizeUser } from '../api'
import {
  Alert, Badge, Button, Checkbox, ConfirmDialog, EmptyState, Field, IconButton,
  LoadingBlock, Modal, PageHeader, Panel, SearchInput, TableShell, useToast,
} from '../components'
import { errorMessage, initials, shortID } from '../utils'

const emptyForm = { name: '', source: 'local' }

export default function Groups() {
  const notify = useToast()
  const [groups, setGroups] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [form, setForm] = useState(null)
  const [pending, setPending] = useState(null)
  const [busy, setBusy] = useState(false)

  const [memberGroup, setMemberGroup] = useState(null)
  const [allUsers, setAllUsers] = useState([])
  const [currentMembers, setCurrentMembers] = useState([])
  const [selected, setSelected] = useState([])
  const [memberQuery, setMemberQuery] = useState('')
  const [memberLoading, setMemberLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.get('/admin/groups')
      setGroups((Array.isArray(data) ? data : []).map(normalizeGroup))
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return groups
    return groups.filter((g) => [g.name, g.source, g.id].some((v) => v.toLowerCase().includes(q)))
  }, [groups, query])

  const openCreate = () => setForm({ mode: 'create', group: null, ...emptyForm })
  const openEdit = (group) => setForm({ mode: 'edit', group, name: group.name, source: group.source })

  const submitForm = (e) => {
    e.preventDefault()
    if (!form.name.trim()) return
    setPending({ type: form.mode, payload: { name: form.name.trim(), source: form.source }, group: form.group })
  }

  const openMembers = async (group) => {
    setMemberGroup(group)
    setMemberQuery('')
    setCurrentMembers([])
    setSelected([])
    setAllUsers([])
    setMemberLoading(true)
    try {
      const [members, users] = await Promise.all([
        api.get(`/admin/groups/${encodeURIComponent(group.id)}/members`),
        api.get('/admin/users'),
      ])
      const m = (Array.isArray(members) ? members : []).map(normalizeUser)
      setCurrentMembers(m)
      setSelected(m.map((u) => u.id))
      setAllUsers((Array.isArray(users) ? users : []).map(normalizeUser))
    } catch (err) {
      notify({ tone: 'error', title: 'Could not load membership', message: errorMessage(err) })
      setMemberGroup(null)
    } finally {
      setMemberLoading(false)
    }
  }

  const toggleSelected = (id) => {
    setSelected((list) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]))
  }

  const confirm = async () => {
    if (!pending) return
    setBusy(true)
    try {
      if (pending.type === 'create') {
        await api.post('/admin/groups', pending.payload)
        notify({ tone: 'success', title: 'Group created', message: pending.payload.name })
        setForm(null)
        await load()
      } else if (pending.type === 'edit') {
        await api.put(`/admin/groups/${encodeURIComponent(pending.group.id)}`, pending.payload)
        setGroups((list) => list.map((g) => g.id === pending.group.id
          ? { ...g, ...pending.payload } : g))
        notify({ tone: 'success', title: 'Group updated', message: pending.payload.name })
        setForm(null)
      } else if (pending.type === 'delete') {
        await api.del(`/admin/groups/${encodeURIComponent(pending.group.id)}`)
        setGroups((list) => list.filter((g) => g.id !== pending.group.id))
        notify({ tone: 'success', title: 'Group deleted', message: pending.group.name })
      } else if (pending.type === 'members') {
        await api.put(`/admin/groups/${encodeURIComponent(memberGroup.id)}/members`, { user_ids: pending.userIDs })
        const chosen = allUsers.filter((u) => pending.userIDs.includes(u.id))
        setCurrentMembers(chosen)
        notify({ tone: 'success', title: 'Membership saved', message: `${chosen.length} ${chosen.length === 1 ? 'user' : 'users'} in ${memberGroup.name}` })
        setMemberGroup(null)
      }
      setPending(null)
    } catch (err) {
      notify({ tone: 'error', title: 'Could not save changes', message: errorMessage(err) })
    } finally {
      setBusy(false)
    }
  }

  const filteredUsers = useMemo(() => {
    const q = memberQuery.trim().toLowerCase()
    if (!q) return allUsers
    return allUsers.filter((u) => [u.email, u.displayName, u.id].some((v) => v.toLowerCase().includes(q)))
  }, [allUsers, memberQuery])

  const confirmCopy = () => {
    if (!pending) return ''
    switch (pending.type) {
      case 'create': return `Create group “${pending.payload.name}” with source ${pending.payload.source}?`
      case 'edit': return `Save changes to “${pending.payload.name}”? Its source will be ${pending.payload.source}.`
      case 'delete': return `Delete group “${pending.group.name}”? Members lose any access granted by rules that reference this group.`
      case 'members': return `Replace the members of “${memberGroup.name}” with ${pending.userIDs.length} selected ${pending.userIDs.length === 1 ? 'user' : 'users'}? This overwrites the full list.`
      default: return 'Confirm this change?'
    }
  }

  return (
    <>
      <PageHeader title="Groups" icon="groups"
        description="Group membership drives policy rules. Local groups are managed here; IdP groups refresh on login."
        actions={<><Button icon="refresh" onClick={load} disabled={loading}>Refresh</Button>
          <Button variant="primary" icon="plus" onClick={openCreate}>New group</Button></>} />

      {error && <Alert tone="error" title="Could not load groups" onDismiss={() => setError(null)}>{errorMessage(error)}</Alert>}

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search groups" label="Search groups" />
        <span className="result-count">{filtered.length} of {groups.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading groups…" /> : (
        filtered.length === 0 ? (
          <EmptyState icon="groups" title={query ? 'No matching groups' : 'No groups yet'}>
            {query ? 'Try a different search term.' : 'Create a local group to organize users for policy rules.'}
            {!query && <div className="empty-action"><Button variant="primary" icon="plus" onClick={openCreate}>New group</Button></div>}
          </EmptyState>
        ) : (
          <TableShell>
            <thead><tr>
              <th>Group</th><th>Source</th><th>Group ID</th><th className="align-right">Actions</th>
            </tr></thead>
            <tbody>
              {filtered.map((g) => (
                <tr key={g.id}>
                  <td><strong>{g.name}</strong></td>
                  <td><Badge tone={g.source === 'idp' ? 'idp' : 'local'}>{g.source}</Badge></td>
                  <td className="mono muted truncate" title={g.id}>{shortID(g.id, 12)}</td>
                  <td>
                    <div className="row-actions">
                      <Button size="sm" icon="users" onClick={() => openMembers(g)} disabled={g.source === 'idp'}
                        title={g.source === 'idp' ? 'IdP membership comes from SSO login' : undefined}>Members</Button>
                      <IconButton icon="check" label={`Edit ${g.name}`} onClick={() => openEdit(g)} disabled={g.source === 'idp'} />
                      <IconButton icon="trash" label={`Delete ${g.name}`} variant="danger" disabled={g.source === 'idp'}
                        onClick={() => setPending({ type: 'delete', group: g })} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableShell>
        )
      )}

      <Modal open={Boolean(form)} onClose={() => setForm(null)}
        title={form?.mode === 'edit' ? 'Edit group' : 'New group'}
        footer={<>
          <Button onClick={() => setForm(null)}>Cancel</Button>
          <Button variant="primary" icon="check" onClick={submitForm} disabled={!form?.name.trim()}>
            Continue
          </Button>
        </>}>
        <form onSubmit={submitForm} className="form-stack">
          <Field label="Name" required htmlFor="group-name">
            <input id="group-name" className="input" value={form?.name || ''} autoFocus
              onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder="engineering" />
          </Field>
          <Field label="Source" hint="Local groups are managed here. IdP groups come from SSO claims and are read-only."
            htmlFor="group-source">
            <select id="group-source" className="input" value={form?.source || 'local'}
              onChange={(e) => setForm((f) => ({ ...f, source: e.target.value }))}>
              <option value="local">local</option>
              {form?.source === 'idp' && <option value="idp">idp</option>}
            </select>
          </Field>
        </form>
      </Modal>

      <Panel open={Boolean(memberGroup)} onClose={() => setMemberGroup(null)}
        title="Group membership" description={memberGroup?.name || ''}
        footer={<>
          <Button onClick={() => setMemberGroup(null)}>Cancel</Button>
          <Button variant="primary" icon="check" onClick={() => setPending({ type: 'members', userIDs: selected })}>
            Save membership
          </Button>
        </>}>
        {memberLoading ? <LoadingBlock label="Loading members…" /> : (
          <>
            <div className="panel-callout">
              <span>Saving replaces all members with your selection. Current members are already selected.</span>
            </div>
            <div className="toolbar"><SearchInput value={memberQuery} onChange={setMemberQuery}
              placeholder="Search users" label="Search users to add" /></div>
            <div className="member-list">
              {filteredUsers.length === 0 && <p className="muted">No users match this search.</p>}
              {filteredUsers.map((u) => (
                <label key={u.id} className="member-row">
                  <input type="checkbox" checked={selected.includes(u.id)} onChange={() => toggleSelected(u.id)} />
                  <span className="avatar avatar-sm">{initials(u.displayName || u.email)}</span>
                  <span className="member-text">
                    <strong>{u.displayName || u.email}</strong>
                    <small>{u.displayName ? u.email : u.id}</small>
                  </span>
                  {currentMembers.some((m) => m.id === u.id) && <Badge tone="info">current</Badge>}
                </label>
              ))}
            </div>
            <p className="muted small">Selected: {selected.length} {selected.length === 1 ? 'user' : 'users'}</p>
          </>
        )}
      </Panel>

      <ConfirmDialog open={Boolean(pending)} onClose={() => setPending(null)} onConfirm={confirm}
        title="Confirm change" message={confirmCopy()} busy={busy}
        confirmLabel={pending?.type === 'delete' ? 'Delete' : 'Save'}
        tone={pending?.type === 'delete' ? 'danger' : 'primary'} />
    </>
  )
}
