import { ChevronRight, FileKey2, Laptop, Plus, Route, Server } from 'lucide-react'
import { Link } from 'react-router-dom'
import { devicesUrl } from '../../components/InstanceNavigation'
import { Button, PageHeader } from '../../components/ui'
import { useControlPlane } from '../../lib/control-plane'
import { FleetReports } from './Activation'
import { presenceLabel, useNodePresence } from './NodePresence'
import { expiresSoon, nodeState, routeState, subnetRouterCapability, time } from './shared'

export function OverviewPage() {
  const { inventory, inventoryPending, inventoryError, hasPermission } = useControlPlane()
  const id = inventory?.network?.network_id
  const canRead = id && hasPermission('node.read', id)
  const { records, unavailable } = useNodePresence(canRead ? [id] : [])
  if (!inventory || !inventory.refreshedAt || inventoryError) return <PageHeader title="Overview" description={inventoryPending ? 'Loading inventory…' : 'Inventory unavailable'} />
  if (!id) return <PageHeader title="Overview" description="Select a network to view its devices." />
  const devices = canRead ? inventory.nodes.filter(node => !nodeState(node).inactive) : []
  const restricted = new Set(inventory.deviceLimits?.filter(item => item.grant_ids.length === 0).map(item => item.node_id))
  const routes = hasPermission('route.read', id) ? inventory.routes.filter(route => routeState(route).actionable) : []
  const pending = routes.filter(route => route.state === 'advertised')
  const expiring = hasPermission('certificate.read', id) ? inventory.certificates.filter(cert => expiresSoon(cert)) : []
  const online = devices.filter(device => presenceLabel(records[device.node_id], unavailable) === 'Online')
  const affected = routes.filter(route => canRead && route.state === 'approved' && presenceLabel(records[route.node_id], unavailable) === 'Offline')
  const heading = !canRead ? 'Overview' : !devices.length ? 'Connect your first device'
    : unavailable ? 'Device status unavailable' : online.length + ' of ' + devices.length + (devices.length === 1 ? ' device online' : ' devices online')
  const description = affected.length ? affected.length + (affected.length === 1 ? ' approved route depends' : ' approved routes depend') + ' on an offline device.'
    : canRead && !devices.length ? 'Pair a Mac, enroll another device or add a server.' : undefined

  return <div className="instance-overview">
    <PageHeader title={heading} description={description} action={hasPermission('enrollment.issue', id) ?
      <Button variant="primary" to="/nodes/new"><Plus size={16} />Add device</Button> : undefined} />
    <section className="attention-list">
      <h2>Needs attention</h2>
      {canRead && <FleetReports key={id} network={id} alertsOnly />}
      {devices.filter(device => restricted.has(device.node_id)).map(device =>
        <Link className="instance-row" to={'/nodes/' + device.node_id} key={device.node_id}>
          <Laptop size={18} /><span><strong>{device.name}</strong><small>No grants selected · Review device access</small></span><ChevronRight size={16} />
        </Link>)}
      {pending.length > 0 && <Link className="instance-row" to="/routes?view=review">
        <Route size={18} /><span><strong>{pending.length === 1 ? '1 route needs approval' : pending.length + ' routes need approval'}</strong></span><ChevronRight size={16} />
      </Link>}
      {expiring.length > 0 && <Link className="instance-row" to="/security?view=expiring">
        <FileKey2 size={18} /><span><strong>{expiring.length === 1 ? '1 certificate expires' : expiring.length + ' certificates expire'} within 30 days</strong>
        <small>Next expiry · {time(Math.min(...expiring.map(cert => cert.not_after_unix_seconds)))}</small></span><ChevronRight size={16} />
      </Link>}
    </section>
    {devices.length > 0 && <section>
      <div className="list-heading"><h2>Devices</h2><Link to={devicesUrl}>View all devices</Link></div>
      {devices.slice(0, 8).map(device => {
        const record = records[device.node_id]
        const count = routes.filter(route => route.node_id === device.node_id && route.state === 'approved').length
        const Icon = count || device.enabled_capabilities & subnetRouterCapability ? Server : Laptop
        return <Link key={device.node_id} className="instance-row" to={'/nodes/' + device.node_id}>
          <Icon size={18} /><span><strong>{device.name || 'Unnamed device'}</strong>
            <small>{!unavailable && record?.last_seen_unix_seconds ? 'Last seen ' + time(record.last_seen_unix_seconds) : 'Added ' + time(device.created_at_unix_seconds)}
              {count > 0 && ' · ' + count + (count === 1 ? ' approved route' : ' approved routes')}</small>
          </span><span className="row-state">{presenceLabel(record, unavailable)}</span><ChevronRight size={16} />
        </Link>
      })}
    </section>}
  </div>
}
