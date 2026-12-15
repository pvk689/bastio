import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Check, Pencil, Plus, RefreshCw, Trash2, UsersRound } from 'lucide-react'
import { api, normalizeGroup, normalizeUser } from '../api'
import {
  Button, ConfirmDialog, LoadingBlock, PageHeader, SearchInput, useLast, useToast,
} from '../components'
import { Alert } from '../components/arc/alert/alert'
import { Badge } from '../components/arc/badge/badge'
import { Checkbox } from '../components/arc/checkbox/checkbox'
import { Dialog, DialogContent } from '../components/arc/dialog/dialog'
import { Drawer, DrawerContent } from '../components/arc/drawer/drawer'
import { EmptyState } from '../components/arc/empty-state/empty-state'
import { Input } from '../components/arc/input/input'
import { MetricCard } from '../components/arc/metric-card/metric-card'
import { Select } from '../components/arc/select/select'
import { SortableDataTable } from '../components/arc/sortable-data-table/sortable-data-table'
import { errorMessage, notifyWarnings, shortID } from '../utils'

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
  const memberRequest = useRef(0)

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
    if (!form?.name.trim()) return
    setPending({ type: form.mode, payload: { name: form.name.trim(), source: form.source }, group: form.group })
  }

  const openMembers = async (group) => {
    const requestId = memberRequest.current + 1
    memberRequest.current = requestId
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
      if (memberRequest.current !== requestId) return
      const m = (Array.isArray(members) ? members : []).map(normalizeUser)
      setCurrentMembers(m)
      setSelected(m.map((u) => u.id))
      setAllUsers((Array.isArray(users) ? users : []).map(normalizeUser))
    } catch (err) {
      if (memberRequest.current !== requestId) return
      notify({ tone: 'error', title: 'Could not load membership', message: errorMessage(err) })
      setMemberGroup(null)
    } finally {
      if (memberRequest.current === requestId) setMemberLoading(false)
    }
  }

  const closeMembers = () => {
    memberRequest.current += 1
    setMemberGroup(null)
    setMemberLoading(false)
  }

  const toggleSelected = (id) => {
    setSelected((list) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]))
  }

  const confirm = async () => {
    if (!pending) return
    setBusy(true)
    try {
      if (pending.type === 'create') {
        const res = await api.post('/admin/groups', pending.payload)
        notify({ tone: 'success', title: 'Group created', message: pending.payload.name })
        notifyWarnings(notify, res)
        setForm(null)
        await load()
      } else if (pending.type === 'edit') {
        const res = await api.put(`/admin/groups/${encodeURIComponent(pending.group.id)}`, pending.payload)
        setGroups((list) => list.map((g) => g.id === pending.group.id
          ? { ...g, ...pending.payload } : g))
        notify({ tone: 'success', title: 'Group updated', message: pending.payload.name })
        notifyWarnings(notify, res)
        setForm(null)
      } else if (pending.type === 'delete') {
        const res = await api.del(`/admin/groups/${encodeURIComponent(pending.group.id)}`)
        setGroups((list) => list.filter((g) => g.id !== pending.group.id))
        notify({ tone: 'success', title: 'Group deleted', message: pending.group.name })
        notifyWarnings(notify, res)
      } else if (pending.type === 'members') {
        const res = await api.put(`/admin/groups/${encodeURIComponent(memberGroup.id)}/members`, { user_ids: pending.userIDs })
        const chosen = allUsers.filter((u) => pending.userIDs.includes(u.id))
        setCurrentMembers(chosen)
        notify({ tone: 'success', title: 'Membership saved', message: `${chosen.length} ${chosen.length === 1 ? 'user' : 'users'} in ${memberGroup.name}` })
        notifyWarnings(notify, res)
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
      case 'create': return `Create group "${pending.payload.name}" with source ${pending.payload.source}?`
      case 'edit': return `Save changes to "${pending.payload.name}"? Its source will be ${pending.payload.source}.`
      case 'delete': return `Delete group "${pending.group.name}"? A group referenced by any rule cannot be deleted; update those rules first.`
      case 'members': return `Replace the members of "${memberGroup?.name}" with ${pending.userIDs.length} selected ${pending.userIDs.length === 1 ? 'user' : 'users'}? This overwrites the full list.`
      default: return 'Confirm this change?'
    }
  }

  const localCount = groups.filter((g) => g.source !== 'idp').length
  const idpCount = groups.length - localCount
  const shownGroup = useLast(memberGroup)
  const shownForm = useLast(form)

  const columns = [
    {
      key: 'name',
      label: 'Group',
      render: (_value, g) => <strong>{g.name}</strong>,
    },
    {
      key: 'source',
      label: 'Source',
      render: (_value, g) => (
        <Badge tone={g.source === 'idp' ? 'info' : 'neutral'}>{g.source}</Badge>
      ),
    },
    {
      key: 'id',
      label: 'Group ID',
      render: (_value, g) => <span className="mono muted truncate" title={g.id}>{shortID(g.id, 12)}</span>,
    },
    {
      key: 'actions',
      label: 'Actions',
      sortable: false,
      render: (_value, g) => (
        <div className="row-actions">
          <Button
            size="sm"
            icon={<UsersRound size={15} strokeWidth={1.75} />}
            disabled={g.source === 'idp'}
            aria-label={`Members of ${g.name}`}
            onClick={() => openMembers(g)}
          >
            Members
          </Button>
          <Button
            size="sm"
            variant="ghost"
            icon={<Pencil size={15} strokeWidth={1.75} />}
            disabled={g.source === 'idp'}
            aria-label={`Edit group ${g.name}`}
            onClick={() => openEdit(g)}
          >
            Edit
          </Button>
          <Button
            size="sm"
            variant="danger"
            icon={<Trash2 size={15} strokeWidth={1.75} />}
            disabled={g.source === 'idp'}
            aria-label={`Delete group ${g.name}`}
            onClick={() => setPending({ type: 'delete', group: g })}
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
        title="Groups"
        description="Group membership drives policy rules. Local groups are managed here; legacy IdP groups are read-only."
        actions={(
          <>
            <Button icon={<RefreshCw size={16} strokeWidth={1.75} />} onClick={load} disabled={loading}>
              Refresh
            </Button>
            <Button variant="primary" icon={<Plus size={16} strokeWidth={1.75} />} onClick={openCreate}>
              New group
            </Button>
          </>
        )}
      />

      {error && (
        <Alert tone="danger" title="Could not load groups" onDismiss={() => setError(null)}>
          {errorMessage(error)}
        </Alert>
      )}

      <div className="metric-grid">
        <MetricCard label="Total groups" value={groups.length} context="Defined in the control plane" />
        <MetricCard label="Local" value={localCount} context="Managed in this console" />
        <MetricCard label="Legacy IdP" value={idpCount} context="Read-only records" />
      </div>

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Search groups" label="Search groups" />
        <span className="result-count">{filtered.length} of {groups.length}</span>
      </div>

      {loading ? <LoadingBlock label="Loading groups..." lines={4} /> : filtered.length === 0 ? (
        <div className="empty-wrap">
          <EmptyState
            icon={<UsersRound size={24} strokeWidth={1.5} />}
            title={query ? 'No matching groups' : 'No groups yet'}
            description={query ? 'Try a different search term.' : 'Create a local group to organize users for policy rules.'}
            action={query
              ? <Button variant="secondary" onClick={() => setQuery('')}>Clear search</Button>
              : <Button variant="primary" icon={<Plus size={16} strokeWidth={1.75} />} onClick={openCreate}>New group</Button>}
            label="Groups"
          />
        </div>
      ) : (
        <SortableDataTable
          rows={filtered}
          columns={columns}
          rowKey="id"
          caption="Groups"
          defaultSort={{ key: 'name', direction: 'asc' }}
          emptyMessage="No groups to show"
        />
      )}

      <Dialog open={Boolean(form)} onOpenChange={(open) => { if (!open) setForm(null) }}>
        <DialogContent title={shownForm?.mode === 'edit' ? 'Edit group' : 'New group'}>
          {shownForm && (
            <form onSubmit={submitForm} className="form-stack">
              <Input
                label="Name"
                value={shownForm.name}
                autoFocus
                placeholder="engineering"
                onChange={(e) => setForm((f) => (f ? { ...f, name: e.target.value } : f))}
              />
              <Select
                label="Source"
                value={shownForm.source || 'local'}
                onValueChange={(value) => setForm((f) => (f ? { ...f, source: value } : f))}
                options={[
                  { value: 'local', label: 'local' },
                  ...(shownForm.source === 'idp' ? [{ value: 'idp', label: 'idp' }] : []),
                ]}
                description="Local groups are managed here. Legacy IdP groups come from older records and are read-only."
              />
              <div className="dialog-actions">
                <Button variant="secondary" onClick={() => setForm(null)}>Cancel</Button>
                <Button type="submit" variant="primary" icon={<Check size={16} strokeWidth={1.75} />} disabled={!shownForm.name.trim()}>
                  Continue
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      </Dialog>

      <Drawer open={Boolean(memberGroup)} onOpenChange={(open) => { if (!open) closeMembers() }}>
        {shownGroup && (
          <DrawerContent title="Group membership" description={shownGroup.name}>
            {memberLoading ? <LoadingBlock label="Loading members..." lines={4} /> : (
              <div className="drawer-stack">
                <Alert tone="info" title="Membership is replaced">
                  Saving replaces all members with your selection. Current members are already selected.
                </Alert>
                <SearchInput value={memberQuery} onChange={setMemberQuery} placeholder="Search users" label="Search users to add" />
                <div className="member-list">
                  {filteredUsers.length === 0 && <p className="muted small">No users match this search.</p>}
                  {filteredUsers.map((u) => (
                    <div key={u.id} className="member-row">
                      <Checkbox
                        label={u.displayName || u.email}
                        description={u.displayName ? u.email : u.id}
                        checked={selected.includes(u.id)}
                        onCheckedChange={() => toggleSelected(u.id)}
                      />
                      {currentMembers.some((m) => m.id === u.id) && <Badge tone="info" size="sm">current</Badge>}
                    </div>
                  ))}
                </div>
                <p className="muted small">Selected: {selected.length} {selected.length === 1 ? 'user' : 'users'}</p>
                <div className="form-footer">
                  <Button variant="secondary" onClick={closeMembers}>Cancel</Button>
                  <Button
                    variant="primary"
                    icon={<Check size={16} strokeWidth={1.75} />}
                    onClick={() => setPending({ type: 'members', userIDs: selected })}
                  >
                    Save membership
                  </Button>
                </div>
              </div>
            )}
          </DrawerContent>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(pending)}
        onClose={() => setPending(null)}
        onConfirm={confirm}
        title="Confirm change"
        message={confirmCopy()}
        busy={busy}
        confirmLabel={pending?.type === 'delete' ? 'Delete' : 'Save'}
        tone={pending?.type === 'delete' ? 'danger' : 'primary'}
      />
    </>
  )
}
