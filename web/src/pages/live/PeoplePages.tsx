import { useState, type ReactNode, type FormEvent } from 'react'
import { Link, NavLink, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { ArrowLeft, ChevronRight, KeyRound, MonitorDot, Plus, UserRound, Users } from 'lucide-react'
import { Button, Callout, Field, FormStack, PageHeader, ResourceLink, SearchField, Section, Status, Toolbar } from '../../components/ui'
import { useControlPlane, type ControllerAccessGrant, type ControllerAccessTeam, type ControllerAccessUser } from '../../lib/control-plane'
import { ErrorMessage, Missing, VisibilityToolbar, nodeState, routeState, time, type RecordVisibility } from './shared'
import { Invitations } from './Invitations'
import './people.css'

function countLabel(count: number, noun: string) {
  return `${count} ${noun}${count === 1 ? '' : 's'}`
}

function DirectoryRow({ to, name, id, team, children }: { to: string; name: string; id: string; team?: boolean; children: ReactNode }) {
  return <li><Link className="people-entry" to={to}>
    <span className="people-entry__icon" aria-hidden="true">{team ? <Users size={18} /> : <UserRound size={18} />}</span>
    <span className="people-entry__name"><strong title={id}>{name}</strong></span>
    <span className="people-entry__facts">{children}</span><ChevronRight size={15} aria-hidden="true" />
  </Link></li>
}

function PeopleBack({ to, children }: { to: string; children: ReactNode }) {
  return <Link className="people-back" to={to}><ArrowLeft size={14} aria-hidden="true" />{children}</Link>
}

function PeopleTabs() {
  const { inventory, hasPermission } = useControlPlane()
  return <nav className="people-tabs" aria-label="People views">
    <NavLink to="/users" end><span>Users</span><span aria-hidden="true">{inventory?.accessUsers.length ?? 0}</span></NavLink>
    <NavLink to="/teams" end><span>Teams</span><span aria-hidden="true">{inventory?.accessTeams.length ?? 0}</span></NavLink>
    {inventory?.network && hasPermission('node.read', inventory.network.network_id) && <NavLink to="/invitations">Invitations</NavLink>}
  </nav>
}

export function InvitationsPage() {
  const { inventory } = useControlPlane()
  const id = inventory?.network?.network_id
  return <div className="people-directory">
    <PageHeader title="People" />
    <PeopleTabs />
    {id && <Invitations key={id} network={id} />}
  </div>
}

export function UsersPage() {
  const { inventory, hasPermission } = useControlPlane()
  const records = inventory?.accessUsers ?? []
  const networkId = inventory?.network?.network_id
  const canReadNodes = Boolean(networkId && hasPermission('node.read', networkId))
  const [visibility, setVisibility] = useState<RecordVisibility>('current')
  const [query, setQuery] = useState('')
  const normalizedQuery = query.trim().toLowerCase()
  const visibleRecords = records.filter((user) => (visibility === 'all' || user.enabled) && (!normalizedQuery || [user.name, user.user_id].some((value) => value.toLowerCase().includes(normalizedQuery))))
  return <div className="people-directory">
    <PageHeader title="People" action={networkId && hasPermission('acl.manage', networkId) ? <Button to="/users/new" variant="primary"><Plus size={16} />Create user</Button> : undefined} />
    <PeopleTabs />
    {records.length > 0 && <VisibilityToolbar value={visibility} onChange={setVisibility} currentLabel="Enabled only" visible={visibleRecords.length} total={records.length}>
      <SearchField label="Search users" placeholder="Search name or user ID" value={query} onChange={setQuery} />
    </VisibilityToolbar>}
    {visibleRecords.length ? <ul className="people-entries" aria-label="Users">{visibleRecords.map(user => <DirectoryRow key={user.user_id} to={`/users/${user.user_id}`} name={user.name} id={user.user_id}>
      <span>{canReadNodes ? countLabel((inventory?.nodes ?? []).filter(node => node.user_id === user.user_id && !nodeState(node).inactive).length, 'device') : 'Device count unavailable'}</span>
      <span>{countLabel((inventory?.accessMemberships ?? []).filter(member => member.user_id === user.user_id).length, 'team')}</span>
      <Status tone={user.enabled ? 'positive' : 'muted'}>{user.enabled ? 'Enabled' : 'Disabled'}</Status>
    </DirectoryRow>)}</ul> : <p className="inline-empty">{records.length ? 'No users match this view.' : 'No people yet. Add a person to pair a Mac or grant access.'}</p>}
  </div>
}

export function UserDetailPage() {
  const { userId } = useParams()
  const { inventory, hasPermission, changeConfiguration, refresh } = useControlPlane()
  const user = inventory?.accessUsers.find((candidate) => candidate.user_id === userId)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  if (!user) return <Missing title="User not found" back="/users" />
  const activeUser = user
  const nodes = (inventory?.nodes ?? []).filter((node) => node.user_id === user.user_id && !nodeState(node).inactive)
  const teamIds = new Set((inventory?.accessMemberships ?? []).filter((member) => member.user_id === user.user_id).map((member) => member.team_id))
  const teams = (inventory?.accessTeams ?? []).filter((team) => teamIds.has(team.team_id))
  const grants = [...(inventory?.accessGrants ?? []), ...(inventory?.resourceGrants ?? [])].filter((grant) => grant.subject_kind === 'user' && grant.subject_id === user.user_id)
  const teamGrants = [...(inventory?.accessGrants ?? []), ...(inventory?.resourceGrants ?? [])].filter(grant => grant.subject_kind === 'team' && teamIds.has(grant.subject_id))
  const canManage = hasPermission('acl.manage', user.network_id)
  const canReadNodes = hasPermission('node.read', user.network_id)
  const epoch = inventory?.network?.configuration_epoch
  const canOffboard = canManage && hasPermission('node.manage', user.network_id) && hasPermission('enrollment.issue', user.network_id)
  async function offboard() {
    if (!canOffboard || !epoch || !Number.isSafeInteger(epoch) || busy) return
    if (!window.confirm(`Remove all access for ${activeUser.name}? This disables their account, revokes every device and pending invitation, and removes team memberships and grants. Re-enabling the account cannot undo this.`)) return
    setBusy(true)
    setError('')
    try {
      await changeConfiguration(`/v1/admin/users/${activeUser.user_id}/offboard`, { method: 'POST', body: { expected_configuration_epoch: epoch } })
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not remove access. Refresh and check the account before retrying.')
    } finally {
      setBusy(false)
    }
  }
  async function toggleUser() {
    try { await changeConfiguration(`/v1/admin/users/${activeUser.user_id}`, { method: 'PATCH', body: { enabled: !activeUser.enabled } }); await refresh() } catch (cause) { setError(cause instanceof Error ? cause.message : 'User update failed.') }
  }
  async function removeGrant(grantId: string, named: boolean) {
    try { await changeConfiguration(`/v1/admin/${named ? 'resource-access-grants' : 'access-grants'}/${grantId}`, { method: 'DELETE' }); await refresh() } catch (cause) { setError(cause instanceof Error ? cause.message : 'Grant removal failed.') }
  }
  return <div className="people-record">
    <PeopleBack to="/users">All users</PeopleBack>
    <PageHeader title={user.name} action={<div className="button-row">{canManage ? <Button to={`/users/${user.user_id}/grants/new`}>Grant access</Button> : null}{user.enabled && hasPermission('enrollment.issue', user.network_id) ? <Button to={`/users/${user.user_id}/enroll`} variant="primary">Add device</Button> : null}</div>} />
    <div className="people-byline"><Status tone={user.enabled ? 'positive' : 'muted'}>{user.enabled ? 'Enabled' : 'Disabled'}</Status><span>{inventory?.network?.name ?? user.network_id}</span></div>
    <ErrorMessage value={error} />
    <div className="people-relationships">
    <Section title="Teams" meta={`${teams.length} assigned`}>{teams.length ? <div className="resource-list">{teams.map((team) => <ResourceLink key={team.team_id} to={`/teams/${team.team_id}`} icon={<Users size={18} />} title={team.name} />)}</div> : <div className="inline-empty">Not in a team.</div>}</Section>
    <Section title="Access grants" meta={`${grants.length} direct`}>{grants.length ? <div className="resource-list">{grants.map((grant) => <AccessGrantRow key={grant.grant_id} grant={grant} inventory={inventory} remove={canManage ? removeGrant : undefined} />)}</div> : <div className="inline-empty">No direct grants.</div>}</Section>
    {teamGrants.length > 0 && <Section title="Team grants" meta={countLabel(teamGrants.length, 'grant')}>
      {teamGrants.map(grant => <Link className="instance-row" key={grant.grant_id} to={'/teams/' + grant.subject_id}>
        <Users size={18} /><div><strong>{teams.find(team => team.team_id === grant.subject_id)?.name ?? 'Team'}</strong>
          <AccessGrantRow grant={grant} inventory={inventory} /></div><ChevronRight size={16} />
      </Link>)}
    </Section>}
    {canReadNodes && <Section title="Devices" meta={`${nodes.length} current`}>{nodes.length ? <div className="resource-list">{nodes.map((node) => <ResourceLink key={node.node_id} to={`/nodes/${node.node_id}`} icon={<MonitorDot size={18} />} title={node.name || node.node_id} meta={inventory?.deviceLimits?.some(limit => limit.node_id === node.node_id) ? 'Limited access' : 'Follows owner access'} state={<Status tone={nodeState(node).tone}>{nodeState(node).label}</Status>} />)}</div> : <div className="inline-empty">No devices assigned.</div>}</Section>}
    </div>
    <details className="people-disclosure"><summary>User details</summary>
      <dl className="people-properties"><div><dt>User ID</dt><dd><code>{user.user_id}</code></dd></div><div><dt>Network ID</dt><dd><code>{user.network_id}</code></dd></div><div><dt>Created</dt><dd>{time(user.created_at_unix_seconds)}</dd></div></dl>
      {canManage && <p>Disabling a user keeps their devices, invitations and grants for later.</p>}
      {canOffboard && <Button variant="danger" disabled={busy || !Number.isSafeInteger(epoch)} onClick={() => void offboard()}>Remove all access</Button>}
      {canManage && <Button disabled={busy} variant={user.enabled ? 'danger' : 'primary'} onClick={() => void toggleUser()}>{user.enabled ? 'Disable user' : 'Enable user'}</Button>}
    </details>
  </div>
}

type NamedGrant = NonNullable<ReturnType<typeof useControlPlane>['inventory']>['resourceGrants'][number]

export function AccessGrantRow({ grant, inventory, remove }: { grant: ControllerAccessGrant | NamedGrant; inventory: ReturnType<typeof useControlPlane>['inventory']; remove?: (id: string, named: boolean) => Promise<void> }) {
  if ('resource_id' in grant) {
    const resource = inventory?.resources.find(item => item.resource_id === grant.resource_id)
    const service = inventory?.services.find(item => item.service_id === grant.service_id)
    return <div className="access-grant-row"><span><strong>{resource?.name ?? grant.resource_id}</strong><small>
      {service?.name ?? grant.service_id} · {resource && service ? (resource.enabled && service.enabled ? 'Configured' : 'Disabled') : 'Unavailable'}
    </small></span>{remove && <Button variant="danger" onClick={() => void remove(grant.grant_id, true)}>Remove</Button>}</div>
  }
  const node = grant.node_id ? inventory?.nodes.find((candidate) => candidate.node_id === grant.node_id) : undefined
  const title = grant.target_kind === 'network' ? `Network: ${inventory?.network?.name ?? grant.network_id}` : grant.target_kind === 'exit' ? `Exit: ${node?.name ?? grant.node_id}` : `Node: ${node?.name ?? grant.node_id}`
  return <div className="access-grant-row"><span><strong>{title}</strong><small>{grant.target_kind === 'network' ? 'Exit access is not included' : grant.target_kind === 'exit' ? 'Default route only' : 'This node only'}</small></span>{remove ? <Button variant="danger" onClick={() => void remove(grant.grant_id, false)}>Remove</Button> : null}</div>
}

export function CreateUserPage() { return <CreateAccessSubject kind="user" /> }
export function CreateTeamPage() { return <CreateAccessSubject kind="team" /> }

function CreateAccessSubject({ kind }: { kind: 'user' | 'team' }) {
  const [params] = useSearchParams()
  const device = params.get('device')
  const { inventory, changeConfiguration, refresh } = useControlPlane()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [creating, setCreating] = useState(false)
  const [error, setError] = useState('')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!inventory?.network || creating) return
    if (!name.trim()) return setError('Enter a name.')
    setCreating(true)
    setError('')
    try {
      const created = await changeConfiguration<ControllerAccessUser | ControllerAccessTeam>(`/v1/admin/networks/${inventory.network.network_id}/${kind === 'user' ? 'users' : 'teams'}`, { method: 'POST', body: { name: name.trim() } })
      await refresh()
      if ('user_id' in created && (device === 'mac' || device === 'client')) {
        navigate('/users/' + created.user_id + '/enroll?type=' + device)
        return
      }
      navigate(kind === 'user' ? `/users/${(created as ControllerAccessUser).user_id}` : `/teams/${(created as ControllerAccessTeam).team_id}`)
    } catch (cause) { setError(cause instanceof Error ? cause.message : `${kind === 'user' ? 'User' : 'Team'} creation failed.`) } finally { setCreating(false) }
  }
  const directory = kind === 'user' ? '/users' : '/teams'
  return <div className="people-editor">
    <PeopleBack to={directory}>All {kind}s</PeopleBack><PageHeader title={`Create ${kind}`} />
    <FormStack onSubmit={submit}>
      <div className="people-editor__context">{kind === 'user' ? <UserRound size={18} /> : <Users size={18} />}<span>Network<strong>{inventory?.network?.name ?? 'No network selected'}</strong></span></div>
      <Field label="Name"><input required autoFocus disabled={creating} value={name} onChange={event => setName(event.target.value)} /></Field>
      <ErrorMessage value={error} />
      <div className="button-row"><Button type="submit" variant="primary" disabled={creating}>Create {kind}</Button><Button to={directory} variant="quiet">Cancel</Button></div>
    </FormStack>
  </div>
}

export function TeamsPage() {
  const { inventory, hasPermission } = useControlPlane()
  const networkId = inventory?.network?.network_id
  const records = inventory?.accessTeams ?? []
  const [query, setQuery] = useState('')
  const normalizedQuery = query.trim().toLowerCase()
  const visibleRecords = records.filter((team) => !normalizedQuery || [team.name, team.team_id].some((value) => value.toLowerCase().includes(normalizedQuery)))
  return <div className="people-directory">
    <PageHeader title="People" action={networkId && hasPermission('acl.manage', networkId) ? <Button to="/teams/new" variant="primary"><Plus size={16} />Create team</Button> : undefined} />
    <PeopleTabs />
    {records.length > 0 && <Toolbar filters={<span className="inventory-result-count" aria-live="polite">{visibleRecords.length} of {records.length} shown</span>}>
      <SearchField label="Search teams" placeholder="Search name or team ID" value={query} onChange={setQuery} />
    </Toolbar>}
    {visibleRecords.length ? <ul className="people-entries" aria-label="Teams">{visibleRecords.map(team => <DirectoryRow team key={team.team_id} to={`/teams/${team.team_id}`} name={team.name} id={team.team_id}>
      <span>{countLabel((inventory?.accessMemberships ?? []).filter(member => member.team_id === team.team_id).length, 'member')}</span>
      <span>{countLabel([...(inventory?.accessGrants ?? []), ...(inventory?.resourceGrants ?? [])].filter(grant => grant.subject_kind === 'team' && grant.subject_id === team.team_id).length, 'grant')}</span>
    </DirectoryRow>)}</ul> : <p className="inline-empty">{records.length ? 'No teams match this search.' : 'No teams yet. Use a team to share access with several people.'}</p>}
  </div>
}

export function TeamDetailPage() {
  const { teamId } = useParams()
  const { inventory, hasPermission, changeConfiguration, refresh } = useControlPlane()
  const team = inventory?.accessTeams.find((candidate) => candidate.team_id === teamId)
  const [selectedUser, setSelectedUser] = useState('')
  const [error, setError] = useState('')
  if (!team) return <Missing title="Team not found" back="/teams" />
  const activeTeam = team
  const memberships = (inventory?.accessMemberships ?? []).filter((member) => member.team_id === team.team_id)
  const memberIds = new Set(memberships.map((member) => member.user_id))
  const members = (inventory?.accessUsers ?? []).filter((user) => memberIds.has(user.user_id))
  const available = (inventory?.accessUsers ?? []).filter((user) => user.enabled && !memberIds.has(user.user_id))
  const grants = [...(inventory?.accessGrants ?? []), ...(inventory?.resourceGrants ?? [])].filter((grant) => grant.subject_kind === 'team' && grant.subject_id === team.team_id)
  const canManage = hasPermission('acl.manage', team.network_id)
  async function changeMember(userId: string, present: boolean) {
    try { await changeConfiguration(`/v1/admin/teams/${activeTeam.team_id}/members/${userId}`, { method: present ? 'PUT' : 'DELETE' }); setSelectedUser(''); await refresh() } catch (cause) { setError(cause instanceof Error ? cause.message : 'Team membership update failed.') }
  }
  async function removeGrant(grantId: string, named: boolean) {
    try { await changeConfiguration(`/v1/admin/${named ? 'resource-access-grants' : 'access-grants'}/${grantId}`, { method: 'DELETE' }); await refresh() } catch (cause) { setError(cause instanceof Error ? cause.message : 'Grant removal failed.') }
  }
  return <div className="people-record">
    <PeopleBack to="/teams">All teams</PeopleBack>
    <PageHeader title={team.name} action={<div className="button-row">{canManage ? <Button to={`/teams/${team.team_id}/grants/new`} variant="primary">Grant access</Button> : null}</div>} />
    <div className="people-byline"><Status>Active</Status><span>{inventory?.network?.name ?? team.network_id}</span></div>
    <ErrorMessage value={error} />
    <div className="people-relationships">
    <Section title="Members" meta={countLabel(members.length, 'user')}>{canManage && available.length ? <div className="inline-editor"><select aria-label="User to add" value={selectedUser} onChange={(event) => setSelectedUser(event.target.value)}><option value="">Choose user</option>{available.map((user) => <option key={user.user_id} value={user.user_id}>{user.name}</option>)}</select><Button disabled={!selectedUser} onClick={() => void changeMember(selectedUser, true)}>Add</Button></div> : null}{members.length ? <div className="resource-list">{members.map((user) => <div className="access-grant-row" key={user.user_id}><ResourceLink to={`/users/${user.user_id}`} icon={<Users size={18} />} title={user.name} />{canManage ? <Button variant="danger" onClick={() => void changeMember(user.user_id, false)}>Remove</Button> : null}</div>)}</div> : <div className="inline-empty">No users in this team.</div>}</Section>
    <Section title="Access grants" meta={`${grants.length} shared`}>{grants.length ? <div className="resource-list">{grants.map((grant) => <AccessGrantRow key={grant.grant_id} grant={grant} inventory={inventory} remove={canManage ? removeGrant : undefined} />)}</div> : <div className="inline-empty">No team grants.</div>}</Section>
    </div>
    <details className="people-disclosure"><summary>Team details</summary>
      <dl className="people-properties"><div><dt>Team ID</dt><dd><code>{team.team_id}</code></dd></div><div><dt>Network ID</dt><dd><code>{team.network_id}</code></dd></div><div><dt>Created</dt><dd>{time(team.created_at_unix_seconds)}</dd></div></dl>
    </details>
  </div>
}

export function CreateGrantPage({ subjectKind }: { subjectKind: 'user' | 'team' }) {
  const { userId, teamId } = useParams()
  const subjectId = subjectKind === 'user' ? userId : teamId
  const { inventory, changeConfiguration, refresh } = useControlPlane()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const [pending, setPending] = useState(false)
  const [targetKind, setTargetKind] = useState<'network' | 'node' | 'exit' | 'resource'>('resource')
  const [resourceId, setResourceId] = useState('')
  const [serviceId, setServiceId] = useState('')
  const [nodeId, setNodeId] = useState('')
  const [error, setError] = useState('')
  const activeNodes = (inventory?.nodes ?? []).filter((node) => !nodeState(node).inactive)
  const exitIds = new Set((inventory?.routes ?? []).filter((route) => route.kind === 'exit' && route.state === 'approved' && routeState(route).actionable).map((route) => route.node_id))
  const choices = targetKind === 'exit' ? activeNodes.filter((node) => exitIds.has(node.node_id)) : activeNodes
  const resources = inventory?.resources.filter(item => item.enabled) ?? []
  const services = inventory?.services.filter(item => item.enabled) ?? []
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    if (!inventory?.network || !subjectId || !subject) return setError('Choose a user or team in this network.')
    const named = targetKind === 'resource'
    if (named && (!resources.some(item => item.resource_id === resourceId) || !services.some(item => item.service_id === serviceId))) {
      return setError('Choose an enabled resource and service.')
    }
    if (!named && targetKind !== 'network' && !choices.some(node => node.node_id === nodeId)) return setError('Choose a valid node.')
    const target = named ? { resource_id: resourceId, service_id: serviceId } : { target_kind: targetKind, ...(targetKind === 'network' ? {} : { node_id: nodeId }) }
    const path = named ? 'resource-access-grants' : 'access-grants'
    setPending(true)
    setError('')
    try {
      await changeConfiguration(`/v1/admin/networks/${inventory.network.network_id}/${path}`, {
        method: 'POST', body: { subject_kind: subjectKind, subject_id: subjectId, ...target },
      })
      await refresh()
      navigate(back)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Access grant failed.')
    } finally { setPending(false) }
  }
  const subject = subjectKind === 'user' ? inventory?.accessUsers.find(user => user.user_id === subjectId) : inventory?.accessTeams.find(team => team.team_id === subjectId)
  const device = subjectKind === 'user' && userId && activeNodes.find(node => node.user_id === userId && node.node_id === params.get('device'))
  const limited = device && inventory?.deviceLimits?.some(limit => limit.node_id === device.node_id)
  const back = device ? '/nodes/' + device.node_id : subjectKind === 'user' ? `/users/${subjectId}` : `/teams/${subjectId}`
  return <div className="people-editor">
    <PeopleBack to={back}>{(device && device.name) || subject?.name || (subjectKind === 'user' ? 'User details' : 'Team details')}</PeopleBack>
    <PageHeader title="Grant access" />
    <FormStack onSubmit={submit}>
      <div className="people-editor__context"><KeyRound size={18} /><span>{subjectKind === 'user' ? 'User' : 'Team'}<strong>{subject?.name ?? subjectId}</strong></span></div>
      <Field label="Access scope"><select value={targetKind} onChange={event => { setNodeId(''); setTargetKind(event.target.value as typeof targetKind) }}><option value="resource">One resource and service</option><option value="network">Entire network, excluding exits</option><option value="node">One node</option><option value="exit">One exit node</option></select></Field>
      {targetKind === 'resource' ? <>
        <Field label="Resource"><select required value={resourceId} onChange={event => setResourceId(event.target.value)}>
          <option value="">Choose resource</option>
          {resources.map(item => <option key={item.resource_id} value={item.resource_id}>{item.name} · {item.target_kind === 'prefix' ? item.prefix : item.node_id}</option>)}
        </select></Field>
        <Field label="Service"><select required value={serviceId} onChange={event => setServiceId(event.target.value)}>
          <option value="">Choose service</option>
          {services.map(item => <option key={item.service_id} value={item.service_id}>{item.name} · {item.protocol.toUpperCase()} {item.ports.map(port => port.first === port.last ? port.first : `${port.first}-${port.last}`).join(', ')}</option>)}
        </select></Field>
        {(!resources.length || !services.length) && <Callout><Link to="/access/catalog">Add a resource and a service</Link> first, or choose another access scope.</Callout>}
      </> : targetKind === 'network' ? <Callout>Network access does not include exit nodes.</Callout> : <Field label={targetKind === 'exit' ? 'Exit node' : 'Node'}><select value={nodeId} onChange={event => setNodeId(event.target.value)}><option value="">Choose node</option>{choices.map(node => <option key={node.node_id} value={node.node_id}>{node.name || node.node_id}</option>)}</select></Field>}
      <ErrorMessage value={error} />
      <p>Devices that follow the owner receive this grant automatically. {device && limited
        ? 'After saving, select the new grant in Edit access for ' + device.name + '.'
        : 'Devices with individual limits keep their current selection.'}</p>
      {subject && <Callout>
        <strong>{subject.name}</strong>{subjectKind === 'team' && ' · ' + inventory?.accessMemberships.filter(member => member.team_id === subjectId).length + ' members'}
        {targetKind === 'resource' ? ' will receive access to ' + (resources.find(item => item.resource_id === resourceId)?.name ?? 'the selected resource') + ' via ' + (services.find(item => item.service_id === serviceId)?.name ?? 'the selected service') + '.'
          : targetKind === 'network' ? ' will receive access to the entire network except exits.' : ' will receive access to ' + (choices.find(item => item.node_id === nodeId)?.name ?? 'the selected device') + '.'}
      </Callout>}
      <div className="button-row"><Button type="submit" disabled={pending} variant="primary">{pending ? 'Saving…' : 'Grant access'}</Button><Button to={back} variant="quiet">Cancel</Button></div>
    </FormStack>
  </div>
}
