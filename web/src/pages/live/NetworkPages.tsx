import { ChevronRight, Laptop, Server, Smartphone } from 'lucide-react'
import { DeviceAccess, ownerGrants } from './DeviceAccess'
import { FleetReports } from './Activation'
import { devicesUrl } from '../../components/InstanceNavigation'
import { InvitationStatus } from './Invitations'
import { lazy, Suspense, useEffect, useMemo, useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { Clipboard, KeyRound, MonitorDot, Network, Plus } from 'lucide-react'
import { ActionPanel, Button, Callout, DataTable, DetailLayout, EmptyState, EntityTitle, Field, FilterSelect, FormLayout, FormStack, IdentityBlock, PageHeader, RecordList, ReviewPanel, Section, Status, TokenBox, Toolbar, SearchField } from '../../components/ui'
import { controllerOrigin, useControlPlane, type ControllerNetwork, type ControllerNode, type ControllerRoute, type IssuedEnrollmentToken } from '../../lib/control-plane'
import type { EnrollmentToken } from '../../generated/management-v1/generated/types.gen'
import { prepareMacInvitation } from '../../lib/mac-invitation'
import { isCanonicalIpPrefix } from '../../lib/ip-prefix'
import { durableNodeEnrollmentCommand, userEnrollmentCommand } from '../../lib/enrollment-commands'
import { NodePresence, useNodePresence } from './NodePresence'
import { ErrorMessage, Missing, NetworkWorkspaceTabs, emptyNodes, exitNodeCapability, nodeState, routeState, subnetRouterCapability, time, type NetworkWorkspaceView, type RecordVisibility } from './shared'

import '../nodes/node-workspace.css'

const NodeMap = lazy(async () => {
  try {
    const module = await import('./NodeMap')
    return { default: module.NodeMap }
  } catch {
    return { default: () => <div role="alert"><p>The node map could not be loaded.</p><Button onClick={() => window.location.reload()}>Reload map</Button></div> }
  }
})

export function NetworksPage() {
  const { inventory, hasPermission, request, refresh, selectNetwork } = useControlPlane()
  const navigate = useNavigate()
  function viewDevice(node: ControllerNode) {
    if (node.network_id !== inventory?.network?.network_id) selectNetwork(node.network_id)
    navigate('/nodes/' + node.node_id)
  }
  const presence = useNodePresence((inventory?.networks ?? []).filter(network => hasPermission('node.read', network.network_id)).map(network => network.network_id))
  const [searchParams] = useSearchParams()
  const requestedView = searchParams.get('view')
  const workspaceView: NetworkWorkspaceView = requestedView === 'nodes' || requestedView === 'map' ? requestedView : 'networks'
  const networkId = inventory?.network?.network_id
  const records = inventory?.nodes ?? emptyNodes
  const [visibility, setVisibility] = useState<RecordVisibility>('current')
  const [networkFilter, setNetworkFilter] = useState('all')
  const [query, setQuery] = useState('')
  const [otherNodes, setOtherNodes] = useState<ControllerNode[]>([])
  const [otherRoutes, setOtherRoutes] = useState<ControllerRoute[]>([])
  const [creatingNetwork, setCreatingNetwork] = useState(false)
  const [networkName, setNetworkName] = useState('')
  const [ipv4Pool, setIPv4Pool] = useState('')
  const [networkPending, setNetworkPending] = useState(false)
  const [networkError, setNetworkError] = useState('')
  const allNodes = useMemo(() => [...records, ...otherNodes].filter((node, index, nodes) => nodes.findIndex((candidate) => candidate.node_id === node.node_id) === index), [otherNodes, records])
  const currentNodes = useMemo(() => allNodes.filter((node) => !nodeState(node).inactive), [allNodes])
  const currentNodeIds = useMemo(() => new Set(currentNodes.map((node) => node.node_id)), [currentNodes])
  const allRoutes = useMemo(() => [...(inventory?.routes ?? []), ...otherRoutes].filter((route, index, routes) => routes.findIndex((candidate) => candidate.route_id === route.route_id) === index), [inventory?.routes, otherRoutes])
  const assignedRecords = networkFilter === 'all' ? allNodes : allNodes.filter((node) => node.network_id === networkFilter)
  const currentAssignedRecords = assignedRecords.filter((node) => !nodeState(node).inactive)
  const normalizedQuery = query.trim().toLowerCase()
  const visibleRecords = assignedRecords.filter((node) => (visibility === 'all' || !nodeState(node).inactive) && (!normalizedQuery || [node.name, node.node_id, node.ipv4_address, node.ipv6_address, inventory?.accessUsers.find(person => person.user_id === node.user_id)?.name].some((value) => value?.toLowerCase().includes(normalizedQuery))))
  const activeVisibleRecords = visibleRecords.filter((node) => !nodeState(node).inactive)
  const historicalVisibleRecords = visibleRecords.filter((node) => nodeState(node).inactive).sort((left, right) => right.created_at_unix_seconds - left.created_at_unix_seconds)
  const activeRoutes = allRoutes.filter((route) => routeState(route).actionable)
  const networkExits = activeRoutes.filter((route) => route.kind === 'exit' && route.state === 'approved' && currentNodeIds.has(route.node_id))
  useEffect(() => {
    let current = true
    const networks = inventory?.networks ?? []
    const requests = networks.filter((network) => network.network_id !== networkId && hasPermission('node.read', network.network_id)).map(async (network) => {
      const prefix = `/v1/admin/networks/${network.network_id}`
      const [nodes, routes] = await Promise.all([
        request<{ nodes: ControllerNode[] }>(`${prefix}/nodes?limit=1000`),
        hasPermission('route.read', network.network_id) ? request<{ routes: ControllerRoute[] }>(`${prefix}/routes?limit=1000`) : Promise.resolve({ routes: [] }),
      ])
      return { nodes: nodes.nodes, routes: routes.routes }
    })
    void Promise.all(requests).then((results) => {
      if (current) { setOtherNodes(results.flatMap((result) => result.nodes)); setOtherRoutes(results.flatMap((result) => result.routes)) }
    }).catch(() => { if (current) { setOtherNodes([]); setOtherRoutes([]) } })
    return () => { current = false }
  }, [hasPermission, inventory?.networks, networkId, request])
  async function createNetwork(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const name = networkName.trim()
    const pool = ipv4Pool.trim()
    if (name.length < 2) return setNetworkError('Enter a network name with at least two characters.')
    if (!isCanonicalIpPrefix(pool, { family: 'ipv4', minBits: 8, maxBits: 30 })) return setNetworkError('Use a canonical, routable IPv4 pool between /8 and /30.')
    if (inventory?.networks.some((network) => network.name.toLowerCase() === name.toLowerCase())) return setNetworkError('A network with this name already exists.')
    setNetworkPending(true); setNetworkError('')
    try {
      await request<ControllerNetwork>('/v1/admin/networks', { method: 'POST', body: { name, ipv4_pool: pool } })
      await refresh()
      setCreatingNetwork(false); setNetworkName(''); setIPv4Pool('')
    } catch (cause) { setNetworkError(cause instanceof Error ? cause.message : 'Could not create the network.') }
    finally { setNetworkPending(false) }
  }
  function viewAction(node: ControllerNode) {
    return node.network_id === networkId
      ? <Button to={'/nodes/' + node.node_id} variant="quiet" aria-label={'View ' + node.name}>View</Button>
      : <Button onClick={() => viewDevice(node)} variant="quiet" aria-label={'Switch network and view ' + node.name}>View</Button>
  }
  function routingRole(node: ControllerNode) {
    if (nodeState(node).inactive) return null
    if (networkExits.some((route) => route.node_id === node.node_id)) return <Status tone="positive">Network exit</Status>
    if (node.enabled_capabilities & exitNodeCapability) return <Status tone="warning">Exit eligible</Status>
    if (activeRoutes.some((route) => route.node_id === node.node_id && route.kind === 'subnet') || node.enabled_capabilities & subnetRouterCapability) return 'Connector'
    const limit = inventory?.deviceLimits?.find(item => item.node_id === node.node_id)
    return limit ? <Status tone="warning">{limit.grant_ids.length ? 'Limited access' : 'No grants'}</Status> : 'Device'
  }
  const workspaceAction = workspaceView === 'networks'
    ? hasPermission('network.create') ? <Button variant="primary" onClick={() => { setCreatingNetwork((value) => !value); setNetworkError('') }}><Plus size={16} />Add network</Button> : undefined
    : workspaceView === 'nodes'
      ? networkId && hasPermission('enrollment.issue', networkId) ? <Button to="/nodes/new" variant="primary"><Plus size={16} />Add device</Button> : undefined
    : undefined
  return <div className="network-workspace-page">
    <PageHeader title={workspaceView === 'networks' ? 'Networks' : 'Devices'} action={workspaceAction} />
    {workspaceView !== 'networks' && <NetworkWorkspaceTabs view={workspaceView} nodes={currentNodes.length} />}
    {workspaceView === 'networks' && creatingNetwork ? <form className="network-create" onSubmit={createNetwork}>
      <header><div><h2>Create network</h2></div></header>
      <div className="network-create__fields"><Field label="Network name"><input autoFocus maxLength={253} placeholder="Development" value={networkName} onChange={(event) => setNetworkName(event.target.value)} /></Field><Field label="IPv4 address pool" hint="Must not overlap an existing network."><input placeholder="100.97.0.0/16" value={ipv4Pool} onChange={(event) => setIPv4Pool(event.target.value)} /></Field></div>
      <ErrorMessage value={networkError} /><footer className="button-row"><Button type="submit" variant="primary" disabled={networkPending}>{networkPending ? 'Creating…' : 'Create network'}</Button><Button type="button" variant="quiet" disabled={networkPending} onClick={() => setCreatingNetwork(false)}>Cancel</Button></footer>
    </form> : null}
    {inventory?.network ? <>
      {workspaceView === 'map' && <Suspense fallback={<p role="status">Loading node map…</p>}>
        <NodeMap networks={inventory.networks} />
      </Suspense>}
      {workspaceView === 'networks' && <section className="network-directory" aria-labelledby="network-groups-title">
        <h2 id="network-groups-title">{inventory.networks.length} {inventory.networks.length === 1 ? 'Network' : 'Networks'}</h2>
        <DataTable rows={inventory.networks} rowKey={(network) => network.network_id} columns={[
          { key: 'name', label: 'Network', render: (network) => {
            const name = <span className="network-directory__name"><Network size={16} aria-hidden="true" />{network.name}</span>
            return hasPermission('network.read', network.network_id)
              ? <Link to={`/infrastructure/networks/${network.network_id}`}>{name}</Link> : name
          } },
          { key: 'pool', label: 'IPv4 pool', render: (network) => <code>{network.ipv4_pool}</code> },
          { key: 'nodes', label: 'Nodes', render: (network) => hasPermission('node.read', network.network_id) ? currentNodes.filter((node) => node.network_id === network.network_id).length : 'Unavailable' },
          { key: 'exits', label: 'Exits', render: (network) => hasPermission('node.read', network.network_id) && hasPermission('route.read', network.network_id) ? networkExits.filter((route) => route.network_id === network.network_id).length : 'Unavailable' },
        ]} />
      </section>}
      {workspaceView === 'nodes' ? <section className="network-nodes" aria-labelledby="network-nodes-title">
        <h2 className="sr-only" id="network-nodes-title">Device list</h2>
        <Toolbar filters={<>{inventory.networks.length > 1 && <FilterSelect label="Network" value={networkFilter} onChange={setNetworkFilter}><option value="all">All networks</option>{inventory.networks.map((network) => <option key={network.network_id} value={network.network_id}>{network.name}</option>)}</FilterSelect>}<FilterSelect label="Record visibility" value={visibility} onChange={(value) => setVisibility(value as RecordVisibility)}><option value="current">Current only</option><option value="all">All records</option></FilterSelect><span className="inventory-result-count" aria-live="polite">{visibleRecords.length} of {visibility === 'all' ? assignedRecords.length : currentAssignedRecords.length} shown</span></>}><SearchField label="Search devices" placeholder="Search device, owner, address or ID" value={query} onChange={setQuery} /></Toolbar>
        {activeVisibleRecords.length > 0 && <div className="node-list-columns" aria-hidden="true"><span>Device</span><span>Address</span><span>Connection</span><span /></div>}
        {activeVisibleRecords.length ? <div className="node-list" role="list" aria-label="Current nodes">{activeVisibleRecords.map((node) => <article className="node-list__row" role="listitem" key={node.node_id}>
          <EntityTitle icon={<MonitorDot size={16} />} subtitle={inventory.accessUsers.find(user => user.user_id === node.user_id)?.name}>{node.name || node.node_id}</EntityTitle>
          <div className="node-list__placement"><span>Address</span>{inventory.networks.length > 1 && <strong>{inventory.networks.find((network) => network.network_id === node.network_id)?.name ?? 'Unassigned'}</strong>}<code>{[node.ipv4_address, node.ipv6_address].filter(Boolean).join(' · ') || 'No address'}</code></div>
          <div className="node-list__posture"><span>Connection</span><div>{routingRole(node)}</div><NodePresence compact record={presence.records[node.node_id]} unavailable={presence.unavailable} /></div>
          <div className="node-list__action">{viewAction(node)}</div>
        </article>)}</div> : null}
        {visibility === 'all' && historicalVisibleRecords.length ? <section className="node-history" aria-labelledby="node-history-title"><header><h3 id="node-history-title">History</h3><span>{historicalVisibleRecords.length} inactive</span></header><div role="list">{historicalVisibleRecords.map((node) => { const state = nodeState(node); const network = inventory.networks.find((candidate) => candidate.network_id === node.network_id); return <article className="node-history__row" role="listitem" key={node.node_id}>
          <EntityTitle icon={<MonitorDot size={15} />} subtitle={inventory.accessUsers.find(user => user.user_id === node.user_id)?.name}>{node.name || node.node_id}</EntityTitle>
          <div className="node-history__context"><strong>{network?.name ?? 'Unassigned'}</strong><span>{time(node.created_at_unix_seconds)}</span></div>
          <Status tone={state.tone}>{state.label}</Status>
          {viewAction(node)}
        </article> })}</div></section> : null}
        {!visibleRecords.length ? <div className="data-empty"><p>{allNodes.length ? 'No devices match these filters.' : 'No devices yet. Add a device to get started.'}</p></div> : null}
      </section> : null}
      {workspaceView === 'nodes' && networkId && hasPermission('node.read', networkId) && <FleetReports key={networkId} network={networkId} />}
    </> : <EmptyState icon={<Network />} title="No networks" />}
  </div>
}

export function NodeDetailPage() {
  const { nodeId } = useParams()
  const { inventory, hasPermission, inventoryPending } = useControlPlane()
  const node = inventory?.nodes.find((candidate) => candidate.node_id === nodeId)
  const presence = useNodePresence(node ? [node.network_id] : [])
  if (!node && inventoryPending) return <p role="status">Loading device…</p>
  if (!node) return <Missing title="Device not found" back={devicesUrl} />
  const state = nodeState(node)
  const canManage = hasPermission('node.manage', node.network_id) && !state.inactive
  const exitRoute = inventory?.routes.find((route) => route.node_id === node.node_id && route.kind === 'exit' && route.state === 'approved' && routeState(route).actionable)
  const subnetRoutes = (inventory?.routes ?? []).filter((route) => route.node_id === node.node_id && route.kind === 'subnet' && routeState(route).actionable)
  const routingRole = exitRoute ? 'Network exit' : node.enabled_capabilities & exitNodeCapability ? 'Eligible for network exit' : subnetRoutes.length || node.enabled_capabilities & subnetRouterCapability ? 'Connector' : 'Device'
  return <div className="node-detail-workspace">
    <PageHeader title="Device details" action={<Button to="/networks?view=nodes" variant="quiet">All devices</Button>} />
    <DetailLayout identity={<IdentityBlock icon={<MonitorDot size={30} />} title={node.name || node.node_id} state={<Status tone={state.tone}>{state.label}</Status>} metadata={[["Added", time(node.created_at_unix_seconds)], ["Network", inventory?.network?.name ?? node.network_id]]} />}>
      {inventory && !state.inactive && node.user_id && hasPermission('acl.read', node.network_id) &&
        <DeviceAccess key={node.node_id} node={node} inventory={inventory} />}
      <Section title="Connection">
        <div className="device-presence"><NodePresence record={presence.records[node.node_id]} unavailable={presence.unavailable} /></div>
        <div className="button-row"><Button to={`${devicesUrl}&reports=open&device=${node.node_id}`} variant="quiet">Device reports</Button>
        {hasPermission('certificate.read', node.network_id) && <Button to={'/security?device=' + node.node_id} variant="quiet">Certificates</Button>}</div>
      </Section>
      <Section title="Overlay addresses"><RecordList rows={[["IPv4", <code>{node.ipv4_address ?? 'Not assigned'}</code>], ["IPv6", <code>{node.ipv6_address ?? 'Not assigned'}</code>]]} /></Section>
      <Section title="Routing"><RecordList rows={[["Routing role", routingRole], ["Network exit route", exitRoute ? <code>{exitRoute.prefix}</code> : 'Not assigned'], ["Subnet routes", subnetRoutes.length]]} /></Section>
      {subnetRoutes.length > 0 && <Section title="Private routes">{subnetRoutes.map(route =>
        <Link className="instance-row" to={'/routes/' + route.route_id} key={route.route_id}><span>{route.prefix}</span><span>{routeState(route).label}</span></Link>)}</Section>}
      <details className="people-disclosure">
        <summary>Device management and IDs</summary>
        <RecordList rows={[["Node ID", <code>{node.node_id}</code>], ["Network ID", <code>{node.network_id}</code>]]} />
        {canManage && <div className="button-row">
          <Button to={`/nodes/${node.node_id}/capabilities`}>Routing capabilities</Button>
          <Button to={`/nodes/${node.node_id}/revoke`} variant="danger">Revoke device</Button>
        </div>}
      </details>
    </DetailLayout>
  </div>
}

function EnrollmentForm({ userId }: { userId?: string }) {
  const { inventory, hasPermission, request, captureSessionBinding, isSessionBindingCurrent, storeIssuedEnrollmentToken } = useControlPlane()
  const navigate = useNavigate()
  const user = userId ? inventory?.accessUsers.find((candidate) => candidate.user_id === userId) : undefined
  const isUserEnrollment = Boolean(userId)
  const [name, setName] = useState('')
  const [params] = useSearchParams()
  const [kind, setKind] = useState(isUserEnrollment ? params.get('type') === 'mac' ? 'mac' : 'ephemeral' : 'durable')
  const grants = user && inventory ? ownerGrants(inventory, user.user_id) : []
  const supportsLimits = Boolean(user && inventory?.deviceLimits)
  const [restrict, setRestrict] = useState<boolean>()
  const startRestricted = supportsLimits && (restrict ?? Boolean(user && hasPermission('acl.manage', user.network_id) && hasPermission('node.read', user.network_id)))
  const [pairingCode, setPairingCode] = useState('')
  const [verification, setVerification] = useState('')
  const mac = isUserEnrollment && kind === 'mac'
  const [hours, setHours] = useState('8')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const network = inventory?.network
    const cleanName = name.trim()
    if (pending) return
    if (!network || (isUserEnrollment && !user?.enabled)) return setError('Choose an enabled user and network.')
    if (!cleanName || new TextEncoder().encode(cleanName).length > 253) return setError('Enter a device name of 1 to 253 bytes.')
    if (restrict && !supportsLimits) return setError('Device limits are unavailable. Refresh and review before continuing.')
    const sessionBinding = captureSessionBinding()
    if (!sessionBinding) return setError('The administrator session changed. Try again.')
    setPending(true); setError('')
    try {
      const seal = mac ? await prepareMacInvitation(pairingCode, verification, network.network_id, controllerOrigin()) : undefined
      if (!isSessionBindingCurrent(sessionBinding)) throw new Error('The administrator session changed. Try again.')
      const expires = Math.floor(Date.now() / 1000) + (isUserEnrollment ? 900 : 86_400)
      const result = await request<EnrollmentToken>('/v1/admin/enrollment-tokens', { method: 'POST', body: {
        network_id: network.network_id,
        ...(user ? { user_id: user.user_id } : {}),
        ...(startRestricted ? { start_restricted: true } : {}),
        label: cleanName,
        requested_name: cleanName,
        expires_at_unix_seconds: expires,
        enrollment_class: mac ? 'remembered' : kind,
        ...(isUserEnrollment ? { session_lifetime_seconds: kind === 'ephemeral' ? Number(hours) * 3600 : 0 } : { enabled_capabilities: 0 }),
      } })
      const host = new URL(controllerOrigin()).host
      if (typeof result.enrollment_token !== 'string' || result.enrollment_token.length === 0) throw new Error('The controller returned an invalid enrollment token.')
      if ((result.start_restricted ?? false) !== startRestricted || (startRestricted && result.user_id !== user?.user_id)) {
        throw new Error('The controller did not confirm the requested access. Cancel this invitation in People.')
      }
      if (mac && (!user || result.user_id !== user.user_id || result.enrollment_class !== 'remembered' ||
        result.expires_at_unix_seconds !== expires || result.enabled_capabilities !== undefined)) {
        throw new Error('The controller returned different enrollment details. Discard this invitation.')
      }
      const invitation = { invitationId: result.token_id, expires, startRestricted }
      const issued: IssuedEnrollmentToken = seal ? { ...await seal(result.enrollment_token, result.expires_at_unix_seconds), ...invitation } : {
        kind: 'command',
        ...invitation, remembered: kind === 'remembered',
        interactive: isUserEnrollment ? 'laneway connect ' + host + (kind === 'ephemeral' ? ' --ephemeral' : ' --remembered') : undefined,
        token: result.enrollment_token,
        heading: 'Invitation for ' + cleanName,
        command: isUserEnrollment
          ? userEnrollmentCommand(host, kind === 'ephemeral' ? 'Ephemeral' : 'Remembered')
          : durableNodeEnrollmentCommand(host),
      }
      if (!storeIssuedEnrollmentToken(sessionBinding, issued)) throw new Error('The administrator session changed before the token could be shown.')
      navigate(isUserEnrollment ? `/users/${userId}/enroll/token` : '/nodes/new/token')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Token issuance failed.') } finally { setPending(false) }
  }
  if (isUserEnrollment && !user?.enabled) return <Missing title="User unavailable" back="/users" />
  return <div className="node-editor-workspace">
    <PageHeader title={isUserEnrollment ? `Add device for ${user?.name ?? 'user'}` : 'Add server or connector'} />
    <FormLayout form={<FormStack onSubmit={submit}>
      <Field label={isUserEnrollment ? 'Device name' : 'Server or connector name'}><input required disabled={pending} value={name} onChange={(event) => setName(event.target.value)} autoComplete="off" /></Field>
      {isUserEnrollment && <>
        <Field label="Enrollment">
          <select value={kind} onChange={event => setKind(event.target.value)} disabled={pending}>
            <option value="ephemeral">Temporary device</option>
            <option value="remembered">Remember this device</option>
            <option value="mac">Laneway for Mac</option>
          </select>
        </Field>
        {mac ? <>
          <Field label="Mac pairing code" hint="Ask the user to select Copy pairing code in the Laneway menu.">
            <input value={pairingCode} onChange={event => setPairingCode(event.target.value)} maxLength={100}
              autoComplete="off" spellCheck={false} placeholder="mac1.…" disabled={pending} />
          </Field>
          <Field label="Check code" hint="Ask the user to read the three groups of four characters by phone.">
            <input value={verification} onChange={event => setVerification(event.target.value.replace(/[\s-]/g, '').toUpperCase())}
              placeholder="ABCD 1234 EF56" maxLength={32} autoComplete="off" spellCheck={false} disabled={pending} />
          </Field>
        </> : kind === 'ephemeral' && <Field label="Lease duration (hours)">
          <input type="number" min="1" max="24" required disabled={pending} value={hours} onChange={event => setHours(event.target.value)} />
        </Field>}
      </>}
      {user && supportsLimits && <Field label="Access after sign-in" hint={startRestricted
        ? 'The device can join. Open it in Devices to choose what it can reach.'
        : 'Includes all current and future personal and team grants.'}>
        <select disabled={pending} value={startRestricted ? 'review' : 'inherit'} onChange={event => setRestrict(event.target.value === 'review')}>
          <option value="review">Start with no grants</option>
          <option value="inherit">Follow owner access</option>
        </select>
      </Field>}
      {user && !supportsLimits && <p>Upgrade the controller database to enable individual device limits.</p>}
      {user && !startRestricted && <Callout>{user.name} has {grants.length} direct or team {grants.length === 1 ? 'grant' : 'grants'}. This device will inherit them. <Link className="review-access" to={'/users/' + user.user_id}>Review access</Link></Callout>}
      <ErrorMessage value={error} />
      <div className="button-row"><Button type="submit" variant="primary" disabled={pending || !inventory?.network || (isUserEnrollment && !user?.enabled)}><KeyRound size={16} />{pending ? 'Issuing…' : mac ? 'Create Mac invitation' : 'Issue token'}</Button><Button to={isUserEnrollment ? `/users/${userId}` : devicesUrl} variant="quiet">Cancel</Button></div>
    </FormStack>} review={<ReviewPanel title="Enrollment review" rows={[
      ['Network', inventory?.network?.name ?? 'No network'],
      ...(isUserEnrollment ? [['User', user?.name ?? 'Unavailable'] as [string, string]] : []),
      ['Connection', kind === 'durable' ? 'Server' : kind === 'ephemeral' ? 'Temporary · ' + hours + ' h' : mac ? 'Mac · Remembered' : 'Remembered'],
      ...(user ? [['Initial access', startRestricted ? 'No grants' : 'Follow owner'] as [string, string]] : []),
      ['Token expires', isUserEnrollment ? '15 minutes' : '24 hours'],
      ['Redemptions', 'One'],
    ]} />} />
  </div>
}

export function AddNodePage() {
  const [params] = useSearchParams()
  const type = params.get('type')
  const { inventory, hasPermission } = useControlPlane()
  const network = inventory?.network
  const canSelect = network && hasPermission('acl.read', network.network_id)
  if (!canSelect && (type === 'mac' || type === 'client')) return <Callout>You need permission to view people before you can assign a device.</Callout>
  if (type === 'server' || !canSelect) return <EnrollmentForm />
  const owners = inventory.accessUsers.filter(person => person.enabled)
  if (type === 'mac' || type === 'client') return <>
    <PageHeader title={type === 'mac' ? 'Pair a Mac' : 'Add a personal device'} description="Select the person who will use this device." />
    {!owners.length && <p>No enabled people in this network.</p>}
    {owners.map(person => <Link key={person.user_id} className="instance-row" to={'/users/' + person.user_id + '/enroll?type=' + type}>
      <span>{person.name}</span><ChevronRight size={16} /></Link>)}
    <div className="button-row">
      {hasPermission('acl.manage', network.network_id) && <Button to={'/users/new?device=' + type} variant="primary">Add person</Button>}
      <Button to="/nodes/new" variant="quiet">Back</Button>
    </div>
  </>
  return <>
    <PageHeader title="Add device" />
    <Link className="instance-row" to="?type=mac"><Laptop /><span><strong>Pair a Mac</strong><small>Use the pairing code from Laneway for Mac.</small></span><ChevronRight /></Link>
    <Link className="instance-row" to="?type=client"><Smartphone /><span><strong>Other personal device</strong><small>Choose an owner and how long the device can connect.</small></span><ChevronRight /></Link>
    <Link className="instance-row" to="?type=server"><Server /><span><strong>Server or connector</strong><small>Issue a single-use token. Configure routing after enrollment.</small></span><ChevronRight /></Link>
    <Button to={devicesUrl} variant="quiet">Cancel</Button>
  </>
}
export function UserEnrollmentPage() { const { userId } = useParams(); return <EnrollmentForm key={userId} userId={userId} /> }

export function TokenPage({ user = false, userId }: { user?: boolean; userId?: string }) {
  const ownerId = useParams().userId ?? userId
  const { peekIssuedEnrollmentToken, clearIssuedEnrollmentToken, isSessionBindingCurrent } = useControlPlane()
  const [copyStatus, setCopyStatus] = useState('')
  const [issued] = useState(() => peekIssuedEnrollmentToken())
  useEffect(() => {
    if (issued) clearIssuedEnrollmentToken(issued.binding)
  }, [clearIssuedEnrollmentToken, issued])
  if (!issued || !isSessionBindingCurrent(issued.binding) || (issued.value.kind !== 'command' && issued.value.kind !== 'mac')) return <Missing title="Token unavailable" back={ownerId ? `/users/${ownerId}/enroll` : user ? '/users' : '/nodes/new'} />
  const token = issued.value
  if (token.kind === 'mac') {
    const copy = async () => {
      try { await navigator.clipboard.writeText(token.token); setCopyStatus('Invitation copied.') }
      catch { setCopyStatus('Select and copy the invitation manually.') }
    }
    return <div className="node-token-workspace">
      <PageHeader title="Invite this Mac" />
      <Callout>Send this link privately to the user. It works once on the paired Mac and expires 15 minutes after issue.</Callout>
      <TokenBox label="Encrypted invitation" value={token.token}><Button onClick={() => void copy()}><Clipboard size={15} />Copy invitation</Button></TokenBox>
      {copyStatus && <p role="status">{copyStatus}</p>}
      <Section title="Confirm the invitation"><p>Read this second code to the user by phone or in person. Ask them to cancel if it differs.</p><strong className="pairing-check">{token.fingerprint.match(/.{1,4}/g)?.join(' ')}</strong></Section>
      {token.invitationId && token.expires && <InvitationStatus id={token.invitationId} expires={token.expires} restricted={token.startRestricted} />}
      <Button to={devicesUrl} variant="primary">Done</Button>
    </div>
  }
  const secret = token.token
  async function copyToken() {
    try { await navigator.clipboard.writeText(secret); setCopyStatus('Token copied.') }
    catch { setCopyStatus('Select the token and copy it manually.') }
  }
  return <div className="node-token-workspace">
    <PageHeader title={token.heading} />
    <Callout tone="warning">Copy this single-use token now.</Callout>
    <TokenBox label="Enrollment token" value={token.token}><Button onClick={() => void copyToken()}><Clipboard size={15} aria-hidden="true" />Copy token</Button></TokenBox>
    {copyStatus && <p role="status">{copyStatus}</p>}
    <Section title={user ? 'Connect the device' : 'Install the server'}>
      {user ? <>
        <p>Run this command on the device and paste the token at the prompt. On Linux, use <code>sudo</code> with the system client.</p>
        <pre className="connection-command" tabIndex={0}><code>{token.interactive}</code></pre>
        {token.remembered && <p>For later connections, run <code>laneway connect</code> under the same account.</p>}
        <details><summary>Use a token file instead</summary>
          <p>Save the token in a private file named <code>laneway.code</code>. Delete it after use.</p>
          <pre className="connection-command" tabIndex={0}><code>{token.command}</code></pre>
          {token.remembered && <p>Then run <code>laneway connect</code>.</p>}
        </details>
      </> : <>
        <p>Save the token in a private file named <code>laneway.code</code> on the server. Run this command there and delete the file after use.</p>
        <pre className="connection-command" tabIndex={0}><code>{token.command}</code></pre>
      </>}
    </Section>
    {token.invitationId && token.expires && <InvitationStatus id={token.invitationId} expires={token.expires} restricted={token.startRestricted} />}
    <Button to={devicesUrl} variant="primary">Done</Button>
  </div>
}

export function NodeCapabilitiesPage() {
  const { nodeId } = useParams()
  const { inventory, changeConfiguration, refresh } = useControlPlane()
  const navigate = useNavigate()
  const node = inventory?.nodes.find((candidate) => candidate.node_id === nodeId)
  const [mask, setMask] = useState(node?.enabled_capabilities ?? 0)
  const [error, setError] = useState('')
  useEffect(() => { if (node) setMask(node.enabled_capabilities) }, [node])
  if (!node) return <Missing title="Node not found" back={devicesUrl} />
  if (nodeState(node).inactive) return <PageHeader title={nodeState(node).label} action={<Button to={`/nodes/${node.node_id}`}>View node</Button>} />
  const activeNode = node
  async function save() {
    try { await changeConfiguration(`/v1/admin/nodes/${activeNode.node_id}/capabilities`, { method: 'PUT', body: { enabled_capabilities: mask } }); await refresh(); navigate(`/nodes/${activeNode.node_id}`) } catch (cause) { setError(cause instanceof Error ? cause.message : 'Update failed.') }
  }
  function setCapability(bit: number, enabled: boolean) { setMask((current) => enabled ? current | bit : current & ~bit) }
  return <div className="node-editor-workspace"><PageHeader title="Routing capabilities" description={`${node.name || node.node_id} in ${inventory?.network?.name ?? 'the selected network'}`} /><ActionPanel><div className="capability-options"><label className="capability-option"><input type="checkbox" checked={Boolean(mask & subnetRouterCapability)} onChange={(event) => setCapability(subnetRouterCapability, event.target.checked)} /><span><strong>Publish subnet routes</strong><small>This node can advertise private destinations in its network.</small></span></label><label className="capability-option"><input type="checkbox" checked={Boolean(mask & exitNodeCapability)} onChange={(event) => setCapability(exitNodeCapability, event.target.checked)} /><span><strong>Eligible for network exit</strong><small>Assign and approve a default route before using this node as an exit.</small></span></label></div><Callout tone="warning">Turning off a capability withdraws the routes that depend on it.</Callout><ErrorMessage value={error} /><div className="button-row"><Button variant="primary" onClick={() => void save()}>Save capabilities</Button><Button to={`/nodes/${node.node_id}`} variant="quiet">Cancel</Button></div></ActionPanel></div>
}

export function NodeRevokePage() {
  const { nodeId } = useParams()
  const { inventory, changeConfiguration, refresh } = useControlPlane()
  const navigate = useNavigate()
  const node = inventory?.nodes.find((candidate) => candidate.node_id === nodeId)
  const [confirmation, setConfirmation] = useState('')
  const [error, setError] = useState('')
  if (!node) return <Missing title="Node not found" back={devicesUrl} />
  if (nodeState(node).inactive) return <PageHeader title={nodeState(node).label} action={<Button to={`/nodes/${node.node_id}`}>View node</Button>} />
  const activeNode = node
  async function revoke() {
    try { await changeConfiguration(`/v1/admin/nodes/${activeNode.node_id}/revoke`, { method: 'POST', body: { reason: 'Revoked by administrator' } }); await refresh(); navigate(`/nodes/${activeNode.node_id}`) } catch (cause) { setError(cause instanceof Error ? cause.message : 'Revocation failed.') }
  }
  return <div className="node-editor-workspace"><PageHeader title={`Revoke ${node.name || node.node_id}`} /><ActionPanel><Callout tone="danger">This action is permanent.</Callout><Field label={`Type ${node.name || node.node_id} to confirm`}><input value={confirmation} onChange={(event) => setConfirmation(event.target.value)} /></Field><ErrorMessage value={error} /><div className="button-row"><Button variant="danger" disabled={confirmation !== (node.name || node.node_id)} onClick={() => void revoke()}>Revoke node</Button><Button variant="quiet" to={`/nodes/${node.node_id}`}>Cancel</Button></div></ActionPanel></div>
}
