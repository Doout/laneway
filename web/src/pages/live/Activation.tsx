import { useEffect, useRef, useState } from 'react'
import { Activity, ChevronDown } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { z } from 'zod'
import { Button, SearchField, Status } from '../../components/ui'
import { zEndpointStatuses, zIdentifier } from '../../generated/management-v1/generated/zod.gen'
import type { EndpointStatus } from '../../generated/management-v1/generated/types.gen'
import { useControlPlane } from '../../lib/control-plane'
import { time } from './shared'
import './activation.css'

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

export function FleetReports({ network, alertsOnly = false }: { network: string; alertsOnly?: boolean }) {
  const { request, hasPermission, inventory } = useControlPlane()
  const [params] = useSearchParams()
  const [reports, setReports] = useState<EndpointStatus[]>()
  const [alerts, setAlerts] = useState<z.infer<typeof alertList>['alerts'] | null | undefined>(null)
  const [revision, setRevision] = useState(0)
  const [error, setError] = useState('')
  const details = useRef<HTMLDetailsElement>(null)
  const expanded = params.get('reports') === 'open'
  const [query, setQuery] = useState(params.get('device') ?? '')
  useEffect(() => {
    if (expanded) details.current?.scrollIntoView?.({ block: 'start' })
  }, [expanded])
  const [now, setNow] = useState(() => Date.now() / 1000)
  const prefix = `/v1/admin/networks/${network}`
  useEffect(() => {
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const controller = new AbortController()
    const poll = async () => {
      const options = { signal: controller.signal }
      const [status, events] = await Promise.allSettled([
        alertsOnly ? Promise.resolve([]) : request(`${prefix}/endpoint-statuses?limit=1000`, options).then(data => zEndpointStatuses.parse(data).endpoint_statuses),
        request(`${prefix}/alerts`, options).then(data => alertList.parse(data).alerts),
      ])
      if (!active) return
      setReports(status.status === 'fulfilled' && status.value.every(item => item.network_id === network) ? status.value : undefined)
      setAlerts(events.status === 'fulfilled' && events.value.every(item => item.network_id === network) ? events.value : undefined)
      timer = setTimeout(poll, 15000)
    }
    void poll()
    const clock = alertsOnly ? undefined : setInterval(() => setNow(Date.now() / 1000), 1000)
    return () => { active = false; controller.abort(); clearTimeout(timer); clearInterval(clock) }
  }, [network, prefix, request, revision, alertsOnly, inventory?.refreshedAt])
  async function acknowledge(id: string) {
    setError('')
    try {
      await request(`${prefix}/alerts/${id}/acknowledge`, { method: 'POST' })
      setRevision(value => value + 1)
    } catch { setError('Could not acknowledge the alert. Refresh to check its status.') }
  }
  const versions = new Set(reports?.map(item => currentReport(item, now)?.product_version).filter(Boolean))
  const active = alerts?.filter(alert => alert.state !== 'resolved') ?? []
  const openCount = active.filter(alert => alert.state === 'open').length
  if (alertsOnly) {
    if (alerts === null) return <p role="status">Checking device alerts…</p>
    if (!alerts) return <p className="signal-warning" role="status">Device alerts unavailable</p>
    return <>
      {active.slice(0, 4).map(alert => <Link className="instance-row" key={alert.alert_id} to={`/networks?view=nodes&reports=open&device=${alert.node_id}`}>
        <Activity size={18} className="signal-warning" />
        <span><strong>{inventory?.nodes.find(node => node.node_id === alert.node_id)?.name || 'Device alert'}</strong>
          <small>{alert.summary}</small></span>
        <span className="row-state">{alert.state === 'open' ? 'Open' : 'Acknowledged'}</span>
      </Link>)}
      {(active.length > 4 || alerts.length === 500) && <Link to="/networks?view=nodes&reports=open">View device reports</Link>}
    </>
  }
  const search = query.trim().toLowerCase()
  return <details className="activation" open={expanded} ref={details}>
    <summary>
      <Activity size={17} aria-hidden="true" />Device reports
      <span className="report-counts"><span>{reports ? `${reports.filter(item => currentReport(item, now)).length} current` : 'Unavailable'}</span>
      <span className={openCount ? 'report-warning' : undefined}>{alerts ? `${openCount} open ${openCount === 1 ? 'alert' : 'alerts'}` : alerts === null ? 'Checking alerts…' : 'Alerts unavailable'}</span></span>
      <ChevronDown size={16} aria-hidden="true" />
    </summary>
    <div className="report-list">
      <SearchField label="Find a device or alert" placeholder="Device name, ID or alert" value={query} onChange={setQuery} />
      {error && <p role="alert">{error}</p>}
      {versions.size > 1 && <p>Devices report different software versions. Check the installed versions before upgrading.</p>}
      {(reports?.length === 1000 || alerts?.length === 500) && <p>This snapshot may omit devices or alerts. It shows up to 1,000 devices and 500 alerts.</p>}
      {active.filter(alert => `${inventory?.nodes.find(node => node.node_id === alert.node_id)?.name ?? ''} ${alert.node_id} ${alert.summary}`.toLowerCase().includes(search)).map(alert => <article key={alert.alert_id}>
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
