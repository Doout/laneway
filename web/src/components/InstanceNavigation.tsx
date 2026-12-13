import { AppWindow, Boxes, ChevronRight, FileKey2, LayoutDashboard, Monitor, Network, Plug, Route, ScrollText, Server, Settings, ShieldCheck, Users, type LucideIcon } from 'lucide-react'
import { Link, useLocation } from 'react-router-dom'
import { useControlPlane, type AdministratorPermission } from '../lib/control-plane'
import { PageHeader } from './ui'

type Item = { label: string; to: string; icon: LucideIcon; hint?: string }
export const devicesUrl = '/networks?view=nodes'
export const twingateUrl = '/infrastructure/integrations/twingate'

export function useInstanceNavigation() {
  const { inventory, hasPermission } = useControlPlane()
  const network = inventory?.network?.network_id
  const can = (permission: AdministratorPermission) => Boolean(network && hasPermission(permission, network))
  const settings: Item[] = []
  const resources: Item[] = []
  const access: Item[] = []
  const primary: Item[] = []
  if (hasPermission('network.list')) {
    primary.push({ label: 'Overview', to: '/overview', icon: LayoutDashboard })
    settings.push({ label: 'Network and relays', to: '/infrastructure', icon: Server, hint: 'Address pools, relay configuration and health' })
  }
  if (can('node.read')) {
    primary.push({ label: 'Devices', to: devicesUrl, icon: Monitor })
    settings.push({ label: 'Networks', to: '/networks', icon: Network, hint: 'View networks and their address pools' })
  }
  if (can('acl.read')) {
    primary.push({ label: 'People', to: '/users', icon: Users })
    resources.push({ label: 'Catalog', to: '/access/catalog', icon: Boxes })
    access.push({ label: 'Grants', to: '/access/grants', icon: Users }, { label: 'Traffic rules', to: '/access', icon: ShieldCheck })
    if (can('node.read')) access.push({ label: 'Check access', to: '/access/check', icon: ShieldCheck })
  }
  if (can('route.read')) resources.push({ label: 'Routes', to: '/routes', icon: Route })
  if (hasPermission('integration.manage')) {
    const integration = { label: 'Twingate', to: twingateUrl, icon: Plug, hint: 'External resources and bridge settings' }
    resources.push(integration)
    settings.push(integration)
  }
  if (resources.length) primary.push({ label: 'Resources', to: resources[0].to, icon: Boxes })
  if (access.length) primary.push({ label: 'Access', to: access[0].to, icon: ShieldCheck })
  if (hasPermission('audit.read_global') || can('audit.read')) primary.push({ label: 'Activity', to: '/audit', icon: ScrollText })
  if (can('certificate.read')) settings.push({ label: 'Certificates', to: '/security', icon: FileKey2, hint: 'Expiration dates, renewal and revocation history' })
  if (hasPermission('application.read') || can('application_installation.read')) {
    settings.push({ label: 'Applications', to: '/applications', icon: AppWindow, hint: 'Registrations and installed applications' })
  }
  if (settings.length) primary.push({ label: 'Settings', to: '/settings', icon: Settings })
  return { primary, settings, resources, access }
}

export function sectionFor(path: string, search: string) {
  if (path === '/networks') return ['nodes', 'map'].includes(new URLSearchParams(search).get('view') ?? '') ? 'Devices' : 'Settings'
  if (path === '/access/catalog' || path === twingateUrl || path.startsWith('/routes')) return 'Resources'
  if (path.startsWith('/nodes')) return 'Devices'
  if (path.startsWith('/users') || path.startsWith('/teams') || path === '/invitations') return 'People'
  if (path.startsWith('/access')) return 'Access'
  if (path === '/overview') return 'Overview'
  return path === '/audit' ? 'Activity' : 'Settings'
}

export function InstanceTabs({ group }: { group: 'resources' | 'access' }) {
  const items = useInstanceNavigation()[group]
  const { pathname } = useLocation()
  if (items.length < 2) return null
  return <nav className="instance-tabs" aria-label={group === 'resources' ? 'Resource views' : 'Access views'}>
    {items.map(item => <Link key={item.to} aria-current={pathname === item.to ? 'page' : undefined} to={item.to}>{item.label}</Link>)}
  </nav>
}

export function SettingsPage() {
  const { settings } = useInstanceNavigation()
  return <>
    <PageHeader title="Settings" />
    <div className="instance-rows">{settings.map(({ to, icon: Icon, label, hint }) =>
      <Link className="instance-row" key={to} to={to}><Icon size={18} /><span><strong>{label}</strong><small>{hint}</small></span><ChevronRight size={16} /></Link>)}
    </div>
  </>
}
