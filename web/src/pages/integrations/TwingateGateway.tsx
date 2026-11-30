import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ArrowRight, Copy, Laptop, Server } from 'lucide-react'
import { Button, Callout, Field, FormStack, Status } from '../../components/ui'
import { type ControllerNetwork, type ControllerNode, useControlPlane } from '../../lib/control-plane'
import {
  allowsSshPort, ResourcePagination, supportsSshGateway, TwingateResources, useTwingateResources,
  type ResourcePage, type TwingateResource,
} from './TwingateResources'

const endpoint = '/v1/admin/integrations/twingate/gateway'
const pollIntervalMs = 5_000

type GatewayConfig = {
  network_id: string
  client_node_id: string
  resource_id: string
  tcp_port: number
}

type GatewayClientEdit = { gatewayId: string; previousClientId: string }
type GatewayAction =
  | { kind: 'enable'; body: GatewayConfig }
  | ({ kind: 'update'; body: GatewayConfig } & GatewayClientEdit)
  | { kind: 'disable'; gatewayId: string }

type GatewayState = 'disabled' | 'provisioning' | 'ready' | 'degraded' | 'removing'
type GatewayStatus = {
  state: GatewayState
  gateway_id: string | null
  network_id: string | null
  client_node_id: string | null
  resource_id: string | null
  destination: string | null
  tcp_port: number | null
  runtime_available: boolean
  detail: string | null
}

const statusLabels = {
  disabled: 'Disabled',
  provisioning: 'Provisioning',
  ready: 'Online',
  degraded: 'Needs attention',
  removing: 'Removing',
}
const statusTones = {
  disabled: 'muted',
  provisioning: 'warning',
  ready: 'positive',
  degraded: 'danger',
  removing: 'warning',
} as const

function errorMessage(failure: unknown, fallback: string) {
  return failure instanceof Error ? failure.message : fallback
}

function savedConfig(status: GatewayStatus | undefined): GatewayConfig | undefined {
  if (!status?.network_id || !status.client_node_id || !status.resource_id || status.tcp_port === null) return
  return {
    network_id: status.network_id,
    client_node_id: status.client_node_id,
    resource_id: status.resource_id,
    tcp_port: status.tcp_port,
  }
}

function useBridgeResource(resourceId: string | null, firstPage: ResourcePage | undefined) {
  const { request } = useControlPlane()
  const [lookup, setLookup] = useState<{
    id: string
    firstPage: ResourcePage
    resource?: TwingateResource
  }>()
  const firstMatch = firstPage?.resources.find(({ id }) => id === resourceId)

  useEffect(() => {
    if (!resourceId || !firstPage?.next_cursor || firstMatch) return
    const initialPage = firstPage
    const id = resourceId
    const controller = new AbortController()
    async function find() {
      const visited = new Set<string>()
      let cursor = initialPage.next_cursor
      let resource: TwingateResource | undefined
      try {
        while (cursor && !visited.has(cursor) && visited.size < 20 && !controller.signal.aborted) {
          visited.add(cursor)
          const page = await request<ResourcePage>('/v1/admin/integrations/twingate/resources?after=' +
            encodeURIComponent(cursor), { signal: controller.signal })
          resource = page.resources.find((row) => row.id === id)
          if (resource) break
          cursor = page.next_cursor
        }
      } catch {
        // A missing resource and a failed verification both withhold connection instructions.
      }
      if (!controller.signal.aborted) setLookup({ id, firstPage: initialPage, resource })
    }
    void find()
    return () => controller.abort()
  }, [firstMatch, firstPage, request, resourceId])

  const checked = lookup?.id === resourceId && lookup.firstPage === firstPage
  return {
    resource: firstMatch ?? (checked ? lookup.resource : undefined),
    checking: Boolean(resourceId && (!firstPage || (firstPage.next_cursor && !firstMatch && !checked))),
  }
}

function BridgeConnection({ destination, port }: { destination: string; port: number }) {
  const [copyFeedback, setCopyFeedback] = useState('')
  const command = 'ssh -p ' + port + ' USERNAME@' + destination

  async function copy() {
    try {
      await navigator.clipboard.writeText(command)
      setCopyFeedback('Command copied.')
    } catch {
      setCopyFeedback('Could not copy the command.')
    }
  }

  return <div className="twingate-connect">
    <h3>Connect over SSH</h3>
    <p>Run on the permitted Laneway client. Replace <code>USERNAME</code> with your SSH username.</p>
    <div className="twingate-command">
      <code>{command}</code>
      <Button variant="quiet" onClick={() => void copy()}><Copy size={15} aria-hidden="true" />Copy command</Button>
    </div>
    {copyFeedback && <p role="status">{copyFeedback}</p>}
    <details className="twingate-instructions">
      <summary>Using a rootless client?</summary>
      <p>Keep the Laneway client running. Set your SSH application to use the Laneway SOCKS5 listener at
        <code> 127.0.0.1:1080</code> by default, with your local proxy credentials. Use your SSH credentials for the host.</p>
    </details>
  </div>
}

function useGatewayClients(networkId: string, attempt: number) {
  const { request } = useControlPlane()
  const [lookup, setLookup] = useState<{ networkId: string; attempt: number; nodes?: ControllerNode[]; error?: string }>()

  useEffect(() => {
    if (!networkId) return
    const controller = new AbortController()
    const path = `/v1/admin/networks/${encodeURIComponent(networkId)}/nodes?limit=1000`
    void request<{ nodes: ControllerNode[] }>(path, { signal: controller.signal })
      .then((result) => {
        if (controller.signal.aborted) return
        const now = Date.now() / 1000
        const nodes = result.nodes.filter((node) => node.network_id === networkId && node.ipv4_address &&
          node.revoked_at_unix_seconds == null && (node.lease_expires_at_unix_seconds == null || node.lease_expires_at_unix_seconds > now))
        setLookup({ networkId, attempt, nodes })
      })
      .catch((failure: unknown) => {
        if (!controller.signal.aborted) setLookup({ networkId, attempt, error: errorMessage(failure, 'Laneway clients could not be loaded.') })
      })
    return () => controller.abort()
  }, [attempt, networkId, request])

  return lookup?.networkId === networkId && lookup.attempt === attempt ? lookup : undefined
}

function GatewayClientField({ clients, clientId, disabled, loading, onChange }: {
  clients: ControllerNode[] | undefined
  clientId: string
  disabled: boolean
  loading: boolean
  onChange: (client: string) => void
}) {
  return <Field label="Permitted client" hint={clients?.length === 0 ? 'Enroll a client with an IPv4 address in this network to continue.' : undefined}>
    <select disabled={disabled || !clients?.length} required value={clientId} onChange={(event) => onChange(event.target.value)}>
      <option value="" disabled>{loading ? 'Loading clients…' : 'Choose a client'}</option>
      {clients?.map((node) => <option key={node.node_id} value={node.node_id}>{node.name} ({node.ipv4_address})</option>)}
    </select>
  </Field>
}

function GatewayForm({ resource, disabled, onCancel, onEnable }: {
  resource: TwingateResource
  disabled: boolean
  onCancel: () => void
  onEnable: (config: GatewayConfig) => void
}) {
  const { request } = useControlPlane()
  const [networks, setNetworks] = useState<ControllerNetwork[]>()
  const [networkChoice, setNetworkChoice] = useState('')
  const [clientChoice, setClientChoice] = useState('')
  const { tcp } = resource.protocols
  const onlyPort = tcp.policy === 'RESTRICTED' && tcp.ports.length === 1 &&
    tcp.ports[0].start === tcp.ports[0].end ? tcp.ports[0].start : undefined
  const [port, setPort] = useState(onlyPort?.toString() ?? (allowsSshPort(resource, 22) ? '22' : ''))
  const [networkError, setNetworkError] = useState('')
  const [attempt, setAttempt] = useState(0)

  const networkId = networkChoice || (networks?.length === 1 ? networks[0].network_id : '')
  const clients = useGatewayClients(networkId, attempt)
  const availableClients = clients?.nodes
  const error = networkError || clients?.error
  const clientId = clientChoice || (availableClients?.length === 1 ? availableClients[0].node_id : '')
  const portValid = allowsSshPort(resource, Number(port))
  const canEnable = availableClients?.some((node) => node.node_id === clientId) && portValid

  useEffect(() => {
    const controller = new AbortController()
    void request<{ networks: ControllerNetwork[] }>('/v1/admin/networks?limit=100', { signal: controller.signal })
      .then((result) => { if (!controller.signal.aborted) setNetworks(result.networks) })
      .catch((failure: unknown) => {
        if (!controller.signal.aborted) setNetworkError(errorMessage(failure, 'Laneway networks could not be loaded.'))
      })
    return () => controller.abort()
  }, [attempt, request])

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!canEnable || error || disabled) return
    onEnable({ network_id: networkId, client_node_id: clientId, resource_id: resource.id, tcp_port: Number(port) })
  }

  return <FormStack onSubmit={submit}>
    <p className="twingate-gateway__description">Allow one Laneway client to reach <strong>{resource.name}</strong> at <code>{resource.address.value}</code>. The saved Twingate token needs <strong>Read, Write &amp; Provision</strong> permissions.</p>
    <div className="twingate-config-fields">
      <Field label="Laneway network" hint={networks?.length === 0 ? 'Create a Laneway network to continue.' : undefined}>
        <select disabled={disabled || !networks?.length} required value={networkId} onChange={(event) => {
          setClientChoice('')
          setNetworkChoice(event.target.value)
        }}>
          <option value="" disabled>{networks ? 'Choose a network' : 'Loading networks…'}</option>
          {networks?.map((network) => <option key={network.network_id} value={network.network_id}>{network.name}</option>)}
        </select>
      </Field>
      <GatewayClientField clients={availableClients} clientId={clientId} disabled={disabled}
        loading={Boolean(networkId) && !clients} onChange={setClientChoice} />
    </div>
    <Field label="SSH port" hint={tcp.policy === 'RESTRICTED' ? `Allowed TCP ports ${tcp.ports.map(({ start, end }) => start === end ? String(start) : `${start}–${end}`).join(', ')}.` : undefined}
      error={port && !portValid ? 'Enter a TCP port allowed by this Twingate resource.' : undefined}>
      <input disabled={disabled} type="number" min={1} max={65535} step={1} required value={port} onChange={(event) => setPort(event.target.value)} />
    </Field>
    {error && <div role="alert"><Callout tone="danger">{error}</Callout></div>}
    <div className="button-row">
      {error && <Button disabled={disabled} onClick={() => { setNetworkError(''); setAttempt((current) => current + 1) }}>Reload networks and clients</Button>}
      <Button type="submit" variant="primary" disabled={disabled || !canEnable || Boolean(error)}>Enable access</Button>
      <Button disabled={disabled} variant="quiet" onClick={onCancel}>Cancel</Button>
    </div>
  </FormStack>
}

function GatewayClientForm({ config, disabled, onCancel, onSave }: {
  config: GatewayConfig
  disabled: boolean
  onCancel: () => void
  onSave: (config: GatewayConfig) => void
}) {
  const [attempt, setAttempt] = useState(0)
  const [clientId, setClientId] = useState(config.client_node_id)
  const lookup = useGatewayClients(config.network_id, attempt)
  const canSave = !disabled && clientId !== config.client_node_id && lookup?.nodes?.some((node) => node.node_id === clientId)

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (canSave) onSave({ ...config, client_node_id: clientId })
  }

  return <FormStack onSubmit={submit}>
    <p className="twingate-gateway__description">Switch SSH access to another client in this Laneway network.</p>
    <GatewayClientField clients={lookup?.nodes} clientId={clientId} disabled={disabled}
      loading={!lookup} onChange={setClientId} />
    {lookup?.error && <div role="alert"><Callout tone="danger">{lookup.error}</Callout></div>}
    <div className="button-row">
      {lookup?.error && <Button disabled={disabled} onClick={() => setAttempt((current) => current + 1)}>Reload clients</Button>}
      <Button type="submit" variant="primary" disabled={!canSave}>Save permitted client</Button>
      <Button disabled={disabled} variant="quiet" onClick={onCancel}>Cancel</Button>
    </div>
  </FormStack>
}

export function TwingateGateway() {
  const { inventory, request } = useControlPlane()
  const [status, setStatus] = useState<GatewayStatus>()
  const [choosingResource, setChoosingResource] = useState(false)
  const resources = useTwingateResources()
  const [resource, setResource] = useState<TwingateResource>()
  const [statusError, setStatusError] = useState('')
  const [writeError, setWriteError] = useState('')
  const [action, setAction] = useState<GatewayAction['kind']>()
  const [refresh, setRefresh] = useState(0)
  const [disableGatewayId, setDisableGatewayId] = useState<string>()
  const [clientEdit, setClientEdit] = useState<GatewayClientEdit & { resourceName: string }>()
  const readController = useRef<AbortController>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const formHeading = useRef<HTMLHeadingElement>(null)
  const active = status !== undefined && status.state !== 'disabled'
  const config = savedConfig(status)
  const boundResource = useBridgeResource(config?.resource_id ?? null, resources.firstPage)
  const gatewayNetworkId = status?.network_id ?? ''
  const gatewayClients = useGatewayClients(inventory?.network?.network_id !== gatewayNetworkId ? gatewayNetworkId : '', refresh)

  useEffect(() => {
    if (action) return
    const controller = new AbortController()
    readController.current = controller
    let timer: ReturnType<typeof setTimeout> | undefined

    async function poll(watch: boolean) {
      if (watch && document.hidden) {
        timer = setTimeout(() => void poll(true), pollIntervalMs)
        return
      }
      try {
        const result = await request<GatewayStatus>(endpoint, { signal: controller.signal })
        if (controller.signal.aborted) return
        setStatus(result)
        setStatusError('')
        watch = result.state !== 'disabled'
        if (watch) {
          setResource(undefined)
          setChoosingResource(false)
        }
      } catch (failure) {
        if (controller.signal.aborted) return
        setStatusError(errorMessage(failure, 'Bridge status could not be loaded.'))
      }
      if (watch) timer = setTimeout(() => void poll(true), pollIntervalMs)
    }

    void poll(active)
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [action, active, refresh, request])

  useEffect(() => {
    if (choosingResource || resource || clientEdit || disableGatewayId) formHeading.current?.focus()
  }, [choosingResource, clientEdit, resource, disableGatewayId])

  async function apply(next: GatewayAction) {
    const method = next.kind === 'disable' ? 'DELETE' : 'PUT'
    const body = next.kind === 'disable' ? undefined : next.body
    const match = next.kind === 'disable' ? next.gatewayId : next.kind === 'update' ? `${next.gatewayId}:${next.previousClientId}` : undefined
    const ifMatch = match ? JSON.stringify(match) : undefined
    readController.current?.abort()
    setAction(next.kind)
    setWriteError('')
    setDisableGatewayId(undefined)
    try {
      const result = await request<GatewayStatus>(endpoint, { method, body, ifMatch })
      setStatus(result)
      setStatusError('')
      setResource(undefined)
      setClientEdit(undefined)
      heading.current?.focus()
    } catch (failure) {
      const fallback = { enable: 'Bridge setup failed.', update: 'Permitted client could not be changed.', disable: 'Bridge removal failed.' }
      setWriteError(errorMessage(failure, fallback[next.kind]))
    } finally {
      setAction(undefined)
    }
  }

  const controlsDisabled = Boolean(action || statusError)
  const canSetUp = status?.state === 'disabled' && status.runtime_available && !controlsDisabled
  const state = status?.state
  const runtimeAvailable = status?.runtime_available === true
  const gatewayId = status?.gateway_id
  const busyLabel = action ? { enable: 'Enabling…', update: 'Updating access…', disable: 'Removing…' }[action] : null
  const networkName = inventory?.networks.find((network) => network.network_id === status?.network_id)?.name
  const client = inventory?.nodes.find((node) => node.node_id === status?.client_node_id) ??
    gatewayClients?.nodes?.find((node) => node.node_id === status?.client_node_id)
  const detail = status?.detail ?? (active && !status.runtime_available ? 'The bridge worker is unavailable.' : null)
  const editing = clientEdit && state === 'ready' && clientEdit.gatewayId === gatewayId && clientEdit.previousClientId === config?.client_node_id

  const savedResource = resources.page?.resources.find(({ id }) => id === config?.resource_id) ?? boundResource.resource
  const destination = status?.destination
  const verified = state === 'ready' && runtimeAvailable && !statusError && !resources.error &&
    config && destination && savedResource && supportsSshGateway(savedResource) &&
    savedResource.address.value.replace(/\/32$/, '') === destination && allowsSshPort(savedResource, config.tcp_port)
  const eligible = resources.page?.resources.filter(supportsSshGateway) ?? []

  function choose(next: TwingateResource) {
    setChoosingResource(false)
    setWriteError('')
    setResource(next)
  }

  function cancelSetup() {
    setChoosingResource(false)
    setResource(undefined)
    setWriteError('')
    heading.current?.focus()
  }

  function resourceAccess(row: TwingateResource) {
    if (!status || statusError) return <span>Access unknown</span>
    if (row.id !== config?.resource_id) return <span className="twingate-access-muted">No bridge access</span>
    return <>
      <strong>{client?.name ?? status.client_node_id ?? 'Client unavailable'}</strong>
      <small>{networkName ?? status.network_id} · SSH · TCP {config.tcp_port}</small>
      <Button variant="quiet" onClick={() => heading.current?.focus()}>View bridge</Button>
    </>
  }

  return <>
    <section className="twingate-gateway" aria-labelledby="twingate-gateway-title">
      <header className="twingate-gateway__header">
        <h2 id="twingate-gateway-title" ref={heading} tabIndex={-1}>Bridge access</h2>
        <div role="status">
          {busyLabel ? <Status tone="warning">{busyLabel}</Status> :
            statusError ? <Status tone="danger">Status unavailable</Status> :
            state && !runtimeAvailable ? <Status tone="warning">Worker unavailable</Status> :
            state ? <Status tone={statusTones[state]}>{statusLabels[state]}</Status> :
            <Status tone="muted">Checking…</Status>}
        </div>
      </header>

      {statusError ? <div className="twingate-feedback" role="alert">
        <Callout tone="danger">{statusError}</Callout>
        <Button onClick={() => setRefresh((current) => current + 1)}>Check bridge status</Button>
      </div> : state === 'disabled' && !runtimeAvailable ? <div className="twingate-bridge-maintenance">
        <p className="twingate-gateway__description">The bridge worker must be running before you can set up access.</p>
        <Button variant="quiet" onClick={() => setRefresh((current) => current + 1)}>Check bridge status</Button>
      </div> : canSetUp && !resource && !choosingResource && <div className="twingate-bridge-maintenance">
        <p className="twingate-gateway__description">Give one Laneway client SSH access to a private host in Twingate.</p>
        <Button variant="primary" onClick={() => setChoosingResource(true)}>Set up bridge</Button>
      </div>}

      {active && config && <div className="twingate-bridge-body">
        <div className="twingate-route">
          <div className="twingate-route__end">
            <Laptop size={19} aria-hidden="true" />
            <div><small>Permitted client</small><strong>{client?.name ?? config.client_node_id}</strong>
              <small>{networkName ?? config.network_id}</small></div>
          </div>
          <ArrowRight size={18} className="twingate-route__arrow" aria-hidden="true" />
          <div className="twingate-route__end">
            <Server size={19} aria-hidden="true" />
            <div><small>Twingate destination</small><strong>{savedResource?.name ?? destination ?? config.resource_id}</strong>
              {destination && <code>{destination}:{config.tcp_port}</code>}</div>
          </div>
        </div>
        {verified && <BridgeConnection key={destination + ':' + config.tcp_port} destination={destination} port={config.tcp_port} />}
        {!verified && !statusError && state === 'ready' && runtimeAvailable && <div className="twingate-feedback">
          <p className="twingate-gateway__description">{boundResource.checking && !resources.error
            ? 'Checking the saved Twingate resource…'
            : 'The saved resource or its SSH port could not be verified.'}</p>
          {(!boundResource.checking || resources.error) && <Button variant="quiet" onClick={() => resources.navigate([null])}>Refresh resource details</Button>}
        </div>}
      </div>}

      {active && <div className="twingate-bridge-maintenance">
        {state === 'provisioning' && !detail && !statusError && <p className="twingate-gateway__description">
          Waiting for the bridge worker to confirm the destination.
        </p>}
        {state === 'degraded' && !detail && runtimeAvailable && !statusError && <p className="twingate-gateway__description">
          The worker could not confirm access to the destination. Check that the resource permits this port, then retry setup.
        </p>}
        {detail && !statusError && <Callout tone={state === 'degraded' ? 'warning' : 'neutral'}>{detail}</Callout>}
        {state === 'degraded' && config && runtimeAvailable && <Button disabled={controlsDisabled}
          onClick={() => void apply({ kind: 'enable', body: config })}>Retry setup</Button>}
        {state === 'ready' && config && gatewayId && <Button disabled={controlsDisabled} onClick={() => {
          setDisableGatewayId(undefined)
          setWriteError('')
          setClientEdit({ gatewayId, previousClientId: config.client_node_id, resourceName: savedResource?.name ?? destination ?? 'Twingate' })
        }}>Edit access</Button>}
        {gatewayId && (state === 'removing' ? <Button disabled={controlsDisabled} onClick={() => void apply({ kind: 'disable', gatewayId })}>Retry removal</Button> :
          <Button variant="quiet" disabled={controlsDisabled} onClick={() => { setClientEdit(undefined); setDisableGatewayId(gatewayId) }}>Remove bridge</Button>)}
      </div>}

      {writeError && <div className="twingate-feedback" role="alert"><Callout tone="danger">{writeError}</Callout></div>}

      {choosingResource && state === 'disabled' && <div className="twingate-picker">
        <h3 tabIndex={-1} ref={formHeading}>Choose a Twingate resource</h3>
        {resources.pending ? <p role="status">Loading Twingate resources…</p> : resources.error ? <>
          <Callout tone="danger">{resources.error}</Callout>
          <Button onClick={() => resources.navigate(resources.cursors)}>Retry resources</Button>
        </> : eligible.length ? <Field label="Twingate resource">
          <select disabled={!canSetUp} value="" onChange={(event) => {
            const next = eligible.find(({ id }) => id === event.target.value)
            if (next) choose(next)
          }}>
            <option value="" disabled>Choose an eligible private host</option>
            {eligible.map((row) => <option key={row.id} value={row.id}>{row.name} ({row.address.value}) · {row.remote_network.name}</option>)}
          </select>
        </Field> : <p>No eligible destinations on this page. An eligible resource is an active Twingate Network resource for a single private IPv4 host that permits the SSH TCP port.</p>}
        <div className="button-row">
          <Button variant="quiet" onClick={cancelSetup}>Cancel</Button>
          <ResourcePagination inventory={resources} />
        </div>
      </div>}

      {((state === 'disabled' && resource) || (editing && config)) && <>
        <div className="twingate-form-header">
          <h3 className="twingate-form-title" ref={formHeading} tabIndex={-1}>SSH access to {resource?.name ?? clientEdit?.resourceName}</h3>
          {resource && <Button variant="quiet" disabled={!canSetUp} onClick={() => {
            setWriteError('')
            setResource(undefined)
            setChoosingResource(true)
          }}>Change resource</Button>}
        </div>
        {state === 'disabled' && resource && <GatewayForm key={resource.id} resource={resource} disabled={!canSetUp}
          onCancel={cancelSetup} onEnable={(body) => void apply({ kind: 'enable', body })} />}
        {editing && config && <GatewayClientForm key={clientEdit.gatewayId} config={config} disabled={controlsDisabled}
          onCancel={() => { setClientEdit(undefined); setWriteError(''); heading.current?.focus() }}
          onSave={(body) => void apply({ kind: 'update', body, ...clientEdit })} />}
      </>}
      {gatewayId && disableGatewayId === gatewayId && state !== 'removing' && <div className="twingate-confirm-removal">
        <h3 tabIndex={-1} ref={formHeading}>Remove bridge access?</h3>
        <p>This withdraws SSH access to {destination}:{status?.tcp_port} and removes the Twingate bridge.</p>
        <div className="button-row">
          <Button variant="danger" disabled={controlsDisabled} onClick={() => void apply({ kind: 'disable', gatewayId })}>Confirm removal</Button>
          <Button variant="quiet" onClick={() => { setDisableGatewayId(undefined); heading.current?.focus() }}>Cancel</Button>
        </div>
      </div>}
    </section>

    <TwingateResources inventory={resources} renderAccess={resourceAccess} showPagination={!choosingResource}
      onRefresh={() => setRefresh((current) => current + 1)} onSetupGateway={canSetUp && !resource ? choose : undefined} />
  </>
}
