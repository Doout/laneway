import { useEffect, useState } from 'react'
import { Activity, ChevronDown, Unplug } from 'lucide-react'
import { Link } from 'react-router-dom'
import { z } from 'zod'
import { Button, SearchField, Status } from '../../components/ui'
import { zEndpointStatuses, zIdentifier } from '../../generated/management-v1/generated/zod.gen'
import type { EndpointStatus } from '../../generated/management-v1/generated/types.gen'
import { useControlPlane } from '../../lib/control-plane'
import { nodeState, routeState, subnetRouterCapability, time } from './shared'
import './activation.css'

export function Activation() {
  const { inventory, hasPermission } = useControlPlane()
  if (!inventory) return null
  const id = inventory.network?.network_id
  const nodes = inventory.nodes.filter(node => !nodeState(node).inactive)
  const routers = nodes.filter(node => node.enabled_capabilities & subnetRouterCapability)
  const routes = inventory.routes.filter(route => route.kind === 'subnet' && route.state === 'approved' && routeState(route).actionable && routers.some(router => router.node_id === route.node_id))
  const users = inventory.accessUsers.filter(user => user.enabled)
  const enrolled = nodes.filter(node => users.some(user => node.user_id === user.user_id))
  const grants = inventory.accessGrants.length + inventory.resourceGrants.length
  const steps = [
    ['Check controller readiness', 'On the controller host, run sudo laneway control readiness.'],
    ['Choose a network', inventory.network?.name ?? 'Add a network with an unused address range.', hasPermission('network.create') && hasPermission('node.read') && '/networks'],
    ['Check the relay', hasPermission('relay.read', id) ? `${inventory.relays.filter(relay => relay.enabled).length} enabled. Check the relay on the host before testing a client.` : 'Relay inventory unavailable.', hasPermission('relay.read', id) && '/infrastructure'],
    ['Enroll a Connector', hasPermission('node.read', id) ? `${routers.length} enrolled with subnet routing permission. Choose a host that can reach the private service.` : 'Node inventory unavailable.', hasPermission('node.read', id) && '/networks?view=nodes'],
    ['Assign a private route', hasPermission('route.read', id) && hasPermission('node.read', id) ? `${routes.length} approved on enrolled routers. Assign only the prefix the service needs.` : 'Route inventory unavailable.', hasPermission('route.manage', id) && '/routes/new'],
    ['Grant access', hasPermission('acl.read', id) ? `${grants} user or team grants. Check who can reach each service and which traffic rules apply.` : 'Access inventory unavailable.', hasPermission('acl.read', id) && '/users'],
    ['Enroll a device', hasPermission('node.read', id) && hasPermission('acl.read', id) ? `${enrolled.length} devices assigned to enabled users. In People, select a user and choose Enroll node.` : 'Device ownership unavailable.', hasPermission('acl.read', id) && '/users'],
    ['Verify access on the device', 'In Access, choose Check a private connection. Then open the service from the device.', hasPermission('acl.read', id) && hasPermission('node.read', id) && '/access'],
  ] as const
  return <details className="activation" open={!id || (hasPermission('node.read', id) && !nodes.length)}>
    <summary><Unplug size={17} aria-hidden="true" />Set up a private connection<ChevronDown size={16} aria-hidden="true" /></summary>
    <ol>{steps.slice(0, id ? steps.length : 2).map(([label, hint, path]) => <li key={label}>
      {path ? <Link to={path}>{label}</Link> : <strong>{label}</strong>}
      <p>{hint}</p>
      {label === 'Enroll a Connector' && !routers.length && inventory.networks.length === 1 && hasPermission('bootstrap_bundle.create') &&
        <p>For a single-network installation, run this on the controller host and follow the invitation instructions on the Linux Docker host.
          <code>sudo laneway control invite --name office --docker --connector --bootstrap</code>
        </p>}
    </li>)}</ol>
  </details>
}

const alertList = z.object({ alerts: z.array(z.object({
  alert_id: zIdentifier, node_id: zIdentifier, network_id: zIdentifier, summary: z.string(), state: z.enum(['open', 'acknowledged', 'resolved']), updated_at: z.int(),
})).max(500) })

const carriers = {
  direct: 'Direct', relay_quic: 'Relay (QUIC)', relay_tcp: 'Relay (TCP fallback)', negotiating: 'Negotiating',
  degraded: 'Degraded', disconnected: 'Disconnected', unknown: 'Unknown',
}

export function currentReport(status: EndpointStatus, now: number) {
  return status.freshness === 'current' && status.expires_at_unix_seconds && status.expires_at_unix_seconds > now &&
    status.last_reported_at_unix_seconds !== undefined && status.last_reported_at_unix_seconds <= now
    ? status.report : undefined
}

export function FleetReports({ network }: { network: string }) {
  const { request, hasPermission } = useControlPlane()
  const [reports, setReports] = useState<EndpointStatus[]>()
  const [alerts, setAlerts] = useState<z.infer<typeof alertList>['alerts']>()
  const [revision, setRevision] = useState(0)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const [now, setNow] = useState(() => Date.now() / 1000)
  const prefix = `/v1/admin/networks/${network}`
  useEffect(() => {
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const controller = new AbortController()
    const poll = async () => {
      const options = { signal: controller.signal }
      const [status, events] = await Promise.allSettled([
        request(`${prefix}/endpoint-statuses?limit=1000`, options).then(data => zEndpointStatuses.parse(data).endpoint_statuses),
        request(`${prefix}/alerts`, options).then(data => alertList.parse(data).alerts),
      ])
      if (!active) return
      setReports(status.status === 'fulfilled' && status.value.every(item => item.network_id === network) ? status.value : undefined)
      setAlerts(events.status === 'fulfilled' && events.value.every(item => item.network_id === network) ? events.value : undefined)
      timer = setTimeout(poll, 15000)
    }
    void poll()
    const clock = setInterval(() => setNow(Date.now() / 1000), 1000)
    return () => { active = false; controller.abort(); clearTimeout(timer); clearInterval(clock) }
  }, [network, prefix, request, revision])
  async function acknowledge(id: string) {
    setError('')
    try {
      await request(`${prefix}/alerts/${id}/acknowledge`, { method: 'POST' })
      setRevision(value => value + 1)
    } catch { setError('Could not acknowledge the alert. Refresh to check its status.') }
  }
  const versions = new Set(reports?.map(item => currentReport(item, now)?.product_version).filter(Boolean))
  const active = alerts?.filter(alert => alert.state !== 'resolved') ?? []
  const search = query.trim().toLowerCase()
  return <details className="activation">
    <summary>
      <Activity size={17} aria-hidden="true" />Endpoint reports
      <span>{reports ? `${reports.filter(item => currentReport(item, now)).length} current` : 'Unavailable'}</span>
      <span className={active.length ? 'report-warning' : undefined}>{alerts ? `${active.length} open ${active.length === 1 ? 'alert' : 'alerts'}` : 'Alerts unavailable'}</span>
      <ChevronDown size={16} aria-hidden="true" />
    </summary>
    <div className="report-list">
      <SearchField label="Find a device or alert" placeholder="Device name, ID or alert" value={query} onChange={setQuery} />
      {error && <p role="alert">{error}</p>}
      {versions.size > 1 && <p>Devices report different software versions. Check the installed versions before upgrading.</p>}
      {(reports?.length === 1000 || alerts?.length === 500) && <p>This snapshot may omit devices or alerts. It shows up to 1,000 devices and 500 alerts.</p>}
      {active.filter(alert => `${alert.node_id} ${alert.summary}`.toLowerCase().includes(search)).map(alert => <article key={alert.alert_id}>
        <Link to={`/nodes/${alert.node_id}`}>{alert.summary}</Link>
        <p>{alert.state} · {time(alert.updated_at)}</p>
        {alert.state === 'open' && hasPermission('node.manage', network) && <Button onClick={() => void acknowledge(alert.alert_id)}>Acknowledge</Button>}
      </article>)}
      {reports?.filter(item => `${item.node_name} ${item.node_id}`.toLowerCase().includes(search)).map(item => {
        const report = currentReport(item, now)
        return <article key={item.node_id}>
          <Link to={`/nodes/${item.node_id}`}>{item.node_name}</Link>
          <p>Last report · {time(item.last_reported_at_unix_seconds)}</p>
          {report ? <>
            <p>{report.platform} {report.product_version} · {carriers[report.carrier_state]} · Routes {report.route_state} · Exit {report.selected_exit_state}</p>
            <p>Certificate {report.certificate_state.replaceAll('_', ' ')} · Policy {report.configuration_state} · Configuration {report.configuration_epoch} of {item.authoritative_configuration_epoch}</p>
            {report.cleanup_failure_count > 0 && <Status tone="danger">{report.cleanup_failure_count} cleanup failures. Check local networking before reconnecting.</Status>}
          </> : <p>{item.freshness === 'node_inactive' ? 'Credentials inactive' : 'No current report'}. Check the device and its controller connection.</p>}
        </article>
      })}
    </div>
  </details>
}
