import { AppWindow, MonitorDot, Server, LayoutDashboard, LogOut, Network, RadioTower, RefreshCw, RotateCw, Route, ScrollText, ShieldCheck, Users } from 'lucide-react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom'
import clsx from 'clsx'
import { useEffect, useState } from 'react'
import { isNetworkScopedAdministratorPermission, useControlPlane, type AdministratorPermission } from '../lib/control-plane'
import { ThemeToggle } from './Theme'
import { MobileNavigation } from './MobileNavigation'
import { QuickFind } from './QuickFind'
import { BrandMark } from './BrandMark'
import { WorkspaceBreadcrumbs } from './WorkspaceBreadcrumbs'

const navigation: Array<{ group: 'Workspace' | 'Network' | 'Operations'; label: string; to: string; activePrefixes?: string[]; icon: typeof LayoutDashboard; permission: AdministratorPermission }> = [
  { group: 'Workspace', label: 'Overview', to: '/overview', icon: LayoutDashboard, permission: 'network.list' },
  { group: 'Network', label: 'Networks', to: '/networks', activePrefixes: ['/networks', '/nodes'], icon: Network, permission: 'node.read' },
  { group: 'Network', label: 'People', to: '/users', activePrefixes: ['/users', '/teams'], icon: Users, permission: 'acl.read' },
  { group: 'Network', label: 'Routes', to: '/routes', icon: Route, permission: 'route.read' },
  { group: 'Network', label: 'Access', to: '/access', icon: ShieldCheck, permission: 'acl.read' },
  { group: 'Operations', label: 'Infrastructure', to: '/infrastructure', activePrefixes: ['/infrastructure', '/integrations'], icon: Server, permission: 'network.list' },
  { group: 'Operations', label: 'Applications', to: '/applications', icon: AppWindow, permission: 'application.read' },
  { group: 'Operations', label: 'Security', to: '/security', icon: RadioTower, permission: 'certificate.read' },
  { group: 'Operations', label: 'Audit', to: '/audit', icon: ScrollText, permission: 'audit.read' },
]

export function ControllerAppShell() {
  const location = useLocation()
  const navigate = useNavigate()
  const [rotationPending, setRotationPending] = useState(false)
  const [signOutPending, setSignOutPending] = useState(false)
  const { session, inventory, inventoryError, inventoryPending, authPending, authError, hasPermission, refresh, rotateSession, signOut } = useControlPlane()
  const inventoryStatus = inventoryPending ? 'Refreshing' : inventoryError ? 'Refresh failed' : inventory ? 'Connected' : 'Connecting'
  const networkId = inventory?.network?.network_id
  const visibleNavigation = navigation.filter((item) => {
    if (item.to === '/audit' && hasPermission('audit.read_global')) return true
    if (item.to === '/applications' && hasPermission('application_installation.read')) return true
    if (!isNetworkScopedAdministratorPermission(item.permission)) return hasPermission(item.permission)
    return Boolean(networkId && hasPermission(item.permission, networkId))
  })

  const searchableNodes = inventory && networkId && hasPermission('node.read', networkId)
    ? inventory.nodes.map(node => ({ label: node.name || node.node_id, icon: MonitorDot, to: `/nodes/${node.node_id}`, kind: 'Node' }))
    : []
  const searchablePeople = inventory && networkId && hasPermission('acl.read', networkId)
    ? inventory.accessUsers.map(user => ({ label: user.name, icon: Users, to: `/users/${user.user_id}`, kind: 'Person' }))
    : []

  useEffect(() => {
    document.documentElement.scrollTop = 0
    document.body.scrollTop = 0
  }, [location.pathname])

  async function handleSignOut() {
    setSignOutPending(true)
    try {
      if (await signOut()) navigate('/sign-in', { replace: true })
    } finally {
      setSignOutPending(false)
    }
  }

  async function handleRotation() {
    setRotationPending(true)
    try {
      await rotateSession()
    } finally {
      setRotationPending(false)
    }
  }

  const navigationMenu = <nav className="sidebar-nav" aria-label="Primary navigation">
    {(['Workspace', 'Network', 'Operations'] as const).map((group) => {
      const items = visibleNavigation.filter((item) => item.group === group)
      if (!items.length) return null
      return <section className="sidebar-nav__group" key={group} aria-label={group}>
        {group !== 'Workspace' ? <span className="sidebar-nav__label">{group}</span> : null}
        {items.map((item) => {
          const Icon = item.icon
          const activePrefixes = item.activePrefixes ?? [item.to]
          const isActive = activePrefixes.some((prefix) => location.pathname === prefix || location.pathname.startsWith(`${prefix}/`))
          return <Link aria-label={item.label} title={item.label} key={item.to} to={item.to} aria-current={isActive ? 'page' : undefined} className={clsx('sidebar-nav__item', isActive && 'is-active')}>
            <Icon aria-hidden="true" size={17} /><span>{item.label}</span>
          </Link>
        })}
      </section>
    })}
  </nav>

  const accountControls = <>
    {session ? <div className="administrator-identity" aria-label="Signed in administrator"><strong>{session.username}</strong><span>{session.role}</span></div> : null}
    <button className="session-refresh-button command-icon-button" type="button" onClick={() => void handleRotation()} disabled={authPending} aria-label="Refresh session" title="Refresh session"><RotateCw aria-hidden="true" size={15} className={rotationPending ? 'is-spinning' : undefined} /></button>
    <button className="sign-out-button command-icon-button" type="button" onClick={() => void handleSignOut()} disabled={authPending} aria-label="Sign out" title={signOutPending ? 'Signing out…' : 'Sign out'}><LogOut aria-hidden="true" size={15} /></button>
  </>

  return <div className="app-shell">
    <aside className="sidebar">
      <Link to="/overview" className="wordmark" aria-label="Laneway overview"><BrandMark /><span>Laneway <small>Instance</small></span></Link>
      {navigationMenu}
      {inventory && <div className="sidebar-environment">
        <span className="sidebar-environment__icon"><Network aria-hidden="true" size={17} /></span>
        <span>
          <strong>{inventory.network?.name}</strong>
          <small>{inventory.networks.length} {inventory.networks.length === 1 ? 'Network' : 'Networks'}</small>
        </span>
      </div>}
    </aside>
    <div className="app-frame">
      <header className="command-bar">
        <MobileNavigation account={accountControls}>{navigationMenu}</MobileNavigation>
        <WorkspaceBreadcrumbs live />
        <div className="command-bar__tools">
          <QuickFind items={[...visibleNavigation, ...searchableNodes, ...searchablePeople]} />
          <div className={clsx('inventory-health', inventoryError && 'is-error', (inventoryPending || !inventory) && 'is-pending')} role="status" title={inventoryError || undefined}><span aria-hidden="true" />{inventoryStatus}</div>
          <button className="refresh-button" type="button" onClick={() => void refresh()} disabled={inventoryPending} aria-label="Refresh controller inventory"><RefreshCw aria-hidden="true" size={15} /></button>
          <ThemeToggle />
          <div className="command-bar__account">{accountControls}</div>
        </div>
      </header>
      {authError ? <div className="session-error" role="alert">{authError}</div> : null}
      <main className="page-content"><Outlet /></main>
    </div>
  </div>
}
