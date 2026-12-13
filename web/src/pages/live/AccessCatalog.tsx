import { InstanceTabs } from '../../components/InstanceNavigation'
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { z } from 'zod'
import { Button, Field, FormStack, PageHeader, SearchField, Section, Status } from '../../components/ui'
import { zAccessResource, zAccessService, zCreateAccessResourceRequest, zCreateAccessServiceRequest, zIdentifier, zUnixSeconds } from '../../generated/management-v1/generated/zod.gen'
import { useControlPlane, type ControllerInventory } from '../../lib/control-plane'
import { ErrorMessage, nodeState, routeState, time, validPorts } from './shared'
import './people.css'

const directory = z.object({
  network_id: zIdentifier, zone: z.string(), valid_until_unix_seconds: zUnixSeconds,
  records: z.array(z.object({ name: z.string(), node_id: zIdentifier, addresses: z.array(z.union([z.ipv4(), z.ipv6()])) })),
  services: z.array(z.object({ name: z.string(), host: z.string(), resource_id: zIdentifier, service_id: zIdentifier })),
})

function PrivateNames({ network }: { network: string }) {
  const { request } = useControlPlane()
  const [data, setData] = useState<z.infer<typeof directory>>()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    if (!data) return
    const expiry = setTimeout(() => { setData(undefined); setError('The directory expired. Refresh to see current names.') },
      Math.max(0, data.valid_until_unix_seconds * 1000 - Date.now()))
    return () => clearTimeout(expiry)
  }, [data])
  async function load() {
    setData(undefined)
    setLoading(true)
    setError('')
    try {
      const parsed = directory.safeParse(await request(`/v1/admin/networks/${network}/private-dns`))
      if (!parsed.success || parsed.data.network_id !== network || parsed.data.zone !== `${network}.laneway.internal` ||
          parsed.data.valid_until_unix_seconds * 1000 <= Date.now()) throw new Error('Private names are unavailable or expired.')
      setData(parsed.data)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not load private names.')
    } finally { setLoading(false) }
  }
  return <details className="people-disclosure" onToggle={event => { if (event.currentTarget.open) void load() }}>
    <summary>Private DNS names</summary>
    <p>This is the administrator directory. Each device receives names according to its access. Checking the directory leaves your DNS settings unchanged.</p>
    {data && <><p>Valid until {time(data.valid_until_unix_seconds)}</p>
      {data.records.map(record => <p key={record.node_id}><code>{record.name}</code> · {record.addresses.join(', ')}</p>)}
      {data.services.map(service => <p key={`${service.resource_id}-${service.service_id}`}>{service.name} · <code>{service.host}</code></p>)}
      {!data.records.length && !data.services.length && <p>No private names published.</p>}
    </>}
    <ErrorMessage value={error} />
    <Button onClick={() => void load()} disabled={loading}>{loading ? 'Loading…' : 'Refresh names'}</Button>
  </details>
}

export function AccessCatalog() {
  const { inventory } = useControlPlane()
  const network = inventory?.network
  if (!inventory || !network) return null
  return <Catalog key={network.network_id} inventory={inventory} network={network.network_id} />
}

function Catalog({ inventory, network }: { inventory: ControllerInventory; network: string }) {
  const { changeConfiguration, hasPermission, refresh } = useControlPlane()
  const [kind, setKind] = useState<'node' | 'prefix' | 'service'>('node')
  const [protocol, setProtocol] = useState('tcp')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const setQuery = (q: string) => setParams(q ? { q } : {}, { replace: true })
  const [adding, setAdding] = useState(false)
  const canEdit = hasPermission('acl.manage', network)
  const nodes = inventory.nodes.filter(item => !nodeState(item).inactive)
  const routes = inventory.routes.filter(item => item.kind === 'subnet' && item.state === 'approved' && routeState(item).actionable)
  const targets = [
    ...inventory.resources.map(item => ({
      type: 'resources' as const, id: item.resource_id, name: item.name, enabled: item.enabled,
      detail: item.target_kind === 'node' ? inventory.nodes.find(node => node.node_id === item.node_id)?.name ?? item.node_id : `${item.prefix} · ${routes.find(route => route.route_id === item.route_id)?.prefix ?? 'Route unavailable'}`,
      grants: inventory.resourceGrants.filter(grant => grant.resource_id === item.resource_id),
    })),
    ...inventory.services.map(item => ({
      type: 'services' as const, id: item.service_id, name: item.name, enabled: item.enabled,
      detail: `${item.protocol.toUpperCase()} ${item.ports.map(port => port.first === port.last ? port.first : `${port.first}-${port.last}`).join(', ')}`,
      grants: inventory.resourceGrants.filter(grant => grant.service_id === item.service_id),
    })),
  ]
  async function save(type: 'resources' | 'services', body: unknown, id?: string) {
    if (pending || !canEdit) return
    setPending(true)
    setError('')
    try {
      const path = id ? `/v1/admin/${type}/${id}` : `/v1/admin/networks/${network}/${type}`
      const response = await changeConfiguration(path, { method: id ? 'PATCH' : 'POST', body })
      const result = type === 'resources' ? zAccessResource.safeParse(response) : zAccessService.safeParse(response)
      if (!result.success || result.data.network_id !== network || (id && ('resource_id' in result.data ? result.data.resource_id : result.data.service_id) !== id)) {
        throw new Error('Unexpected controller response. Refresh to check what changed.')
      }
      setAdding(false)
      setQuery('')
      await refresh()
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Could not save this change.') }
    finally { setPending(false) }
  }
  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const name = String(form.get('name')).trim()
    if (kind === 'service') {
      const ports = String(form.get('ports') ?? '').trim()
      if (!validPorts(ports)) return setError('Enter ports from 1 to 65535 or ranges such as 8000-8010.')
      const result = zCreateAccessServiceRequest.safeParse({ name, protocol, ...(ports ? {
        ports: ports.split(',').map(entry => {
          const [first, last] = entry.trim().split('-').map(Number)
          return { first, last: last ?? first }
        }),
      } : {}) })
      if (!result.success) return setError('Check the service name, protocol and port ranges.')
      void save('services', result.data)
    } else {
      const target = kind === 'node' ? { node_id: form.get('node') } : { route_id: form.get('route'), prefix: String(form.get('prefix')).trim() }
      const result = zCreateAccessResourceRequest.safeParse({ name, target_kind: kind, ...target })
      if (!result.success) return setError('Check the resource name and destination. Use a network prefix such as 10.0.0.8/32.')
      void save('resources', result.data)
    }
  }
  return <div className="people-record">
    <PageHeader title="Resources" action={canEdit && !adding && <Button variant="primary" onClick={() => { setAdding(true); setError('') }}>Add resource or service</Button>} />
    <InstanceTabs group="resources" />
    <ErrorMessage value={error} />
    {canEdit && adding && <FormStack onSubmit={create}>
      <Field label="Type"><select disabled={pending} value={kind} onChange={event => setKind(event.target.value as typeof kind)}>
        <option value="node">Enrolled node</option><option value="prefix">Private address range</option><option value="service">Service</option>
      </select></Field>
      <Field label="Name"><input name="name" required maxLength={253} disabled={pending} /></Field>
      {kind === 'node' && <Field label="Node"><select name="node" required disabled={pending}>
        <option value="">Choose a node</option>{nodes.map(node => <option key={node.node_id} value={node.node_id}>{node.name}</option>)}
      </select></Field>}
      {kind === 'prefix' && <>
        <Field label="Approved route"><select name="route" required disabled={pending}>
          <option value="">Choose a route</option>{routes.map(route => <option key={route.route_id} value={route.route_id}>{route.prefix} · {inventory.nodes.find(node => node.node_id === route.node_id)?.name ?? route.node_id}</option>)}
        </select></Field>
        <Field label="Destination within this route"><input name="prefix" required placeholder="10.0.0.8/32" disabled={pending} /></Field>
      </>}
      {kind === 'service' && <>
        <Field label="Protocol"><select value={protocol} onChange={event => setProtocol(event.target.value)} disabled={pending}>
          {['tcp', 'udp', 'icmp', 'icmpv6'].map(value => <option value={value} key={value}>{value.toUpperCase()}</option>)}
        </select></Field>
        {['tcp', 'udp'].includes(protocol) && <Field label="Ports"><input name="ports" required placeholder="443, 8000-8010" disabled={pending} /></Field>}
      </>}
      <div className="button-row">
        <Button type="submit" disabled={pending} variant="primary">{kind === 'service' ? 'Create service' : 'Create resource'}</Button>
        <Button type="button" disabled={pending} onClick={() => setAdding(false)}>Cancel</Button>
      </div>
    </FormStack>}
    <SearchField label="Find resources and services" placeholder="Name, address or protocol" value={query} onChange={setQuery} />
    {(['resources', 'services'] as const).map(type => {
      const visible = targets.filter(item => item.type === type && `${item.name} ${item.detail}`.toLowerCase().includes(query.trim().toLowerCase()))
      return <Section key={type} title={type === 'resources' ? 'Resources' : 'Services'} meta={String(visible.length)}>
        {!visible.length && <p>{query ? 'No matching ' + type + '.' : type === 'resources' ? 'No local resources. Add a device or private destination.' : 'No services. Define the protocol and ports a person can use.'}</p>}
        {visible.map(item => <div key={item.id} className="access-grant-row">
          <span><strong>{item.name}</strong><small>{item.detail}</small>
            <Status tone="muted">{item.enabled ? 'Enabled' : 'Disabled'}</Status>
            {item.grants.map(grant => {
              const user = grant.subject_kind === 'user'
              const name = user ? inventory.accessUsers.find(person => person.user_id === grant.subject_id)?.name : inventory.accessTeams.find(team => team.team_id === grant.subject_id)?.name
              const other = item.type === 'resources' ? inventory.services.find(service => service.service_id === grant.service_id) : inventory.resources.find(resource => resource.resource_id === grant.resource_id)
              return <small key={grant.grant_id}><Link to={`/${user ? 'users' : 'teams'}/${grant.subject_id}`}>{name ?? grant.subject_id}</Link> · {other?.name ?? 'Unavailable'}</small>
            })}
          </span>
          {canEdit && <Button disabled={pending || adding} onClick={() => {
            if (window.confirm(`${item.enabled ? 'Disable' : 'Enable'} ${item.name}? This affects ${item.grants.length} grants.`)) void save(type, { enabled: !item.enabled }, item.id)
          }}>{item.enabled ? 'Disable' : 'Enable'}</Button>}
        </div>)}
      </Section>
    })}
    <PrivateNames key={inventory.network?.configuration_epoch} network={network} />
  </div>
}
