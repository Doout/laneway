import { Boxes, ChevronDown, Monitor, RefreshCw, Route, Users } from 'lucide-react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { sectionFor, useInstanceNavigation } from './InstanceNavigation'
import './instance.css'
import { useEffect, useState } from 'react'
import { useControlPlane } from '../lib/control-plane'
import { ThemeToggle } from './Theme'
import { MobileNavigation } from './MobileNavigation'
import { QuickFind } from './QuickFind'
import { BrandMark } from './BrandMark'

export function ControllerAppShell() {
  const location = useLocation()
  const navigate = useNavigate()
  const [rotationPending, setRotationPending] = useState(false)
  const [signOutPending, setSignOutPending] = useState(false)
  const { session, inventory, inventoryError, inventoryPending, authPending, authError, hasPermission, selectNetwork, refresh, rotateSession, signOut } = useControlPlane()
  const { primary, settings, resources, access } = useInstanceNavigation()
  const section = sectionFor(location.pathname, location.search)
  const networkId = inventory?.network?.network_id
  const pages = [...primary, ...resources, ...access, ...settings]
  const search = pages.filter((item, i) => pages.findIndex(other => item.to === other.to) === i)
  const records = inventory && networkId ? [
    ...hasPermission('node.read', networkId) ? inventory.nodes.map(node => ({ label: node.name || node.node_id, icon: Monitor, to: '/nodes/' + node.node_id, kind: 'Device' })) : [],
    ...hasPermission('acl.read', networkId) ? [
      ...inventory.accessUsers.map(user => ({ label: user.name, icon: Users, to: '/users/' + user.user_id, kind: 'Person' })),
      ...inventory.accessTeams.map(team => ({ label: team.name, icon: Users, to: '/teams/' + team.team_id, kind: 'Team' })),
      ...inventory.resources.map(resource => ({ label: resource.name, icon: Boxes, to: '/access/catalog?q=' + encodeURIComponent(resource.name), kind: 'Resource' })),
    ] : [],
    ...hasPermission('route.read', networkId) ? inventory.routes.map(route => ({ label: route.prefix, icon: Route, to: '/routes/' + route.route_id, kind: 'Route' })) : [],
  ] : []
  const updated = inventory?.refreshedAt
  const status = inventoryPending ? 'Refreshing inventory…' : inventoryError ? 'Refresh failed' : updated ? 'Updated ' + new Date(updated).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''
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
    {primary.map(({ to, label, icon: Icon }) => <Link key={to} title={label} aria-label={label} to={to}
      aria-current={section === label ? 'page' : undefined} className={'sidebar-nav__item' + (section === label ? ' is-active' : '')}>
      <Icon aria-hidden="true" size={17} /><span>{label}</span>
    </Link>)}
  </nav>

  const account = <div className="instance-account">
    <span>{session?.username} · {session?.role}</span>
    <ThemeToggle />
    <button type="button" onClick={() => void handleRotation()} disabled={authPending}>{rotationPending ? 'Refreshing…' : 'Refresh session'}</button>
    <button type="button" onClick={() => void handleSignOut()} disabled={authPending}>{signOutPending ? 'Signing out…' : 'Sign out'}</button>
  </div>

  return <div className="app-shell instance-shell">
    <aside className="sidebar">
      <Link to="/overview" className="wordmark" aria-label="Laneway overview"><BrandMark /><span>Laneway <small>Instance</small></span></Link>
      {navigationMenu}
    </aside>
    <div className="app-frame">
      <header className="command-bar">
        <MobileNavigation account={account}>{navigationMenu}</MobileNavigation>
        {inventory && inventory.networks.length > 1 ?
          <select className="network-picker" aria-label="Select network" value={networkId ?? ''} onChange={event => { selectNetwork(event.target.value); navigate('/overview') }}>
            <option disabled value="">Select network</option>
            {inventory.networks.map(network => <option value={network.network_id} key={network.network_id}>{network.name}</option>)}
          </select> : <span className="instance-name">{inventory?.network?.name}</span>}
        <div className="command-bar__tools">
          <QuickFind items={[...search, ...records]} />
          <small role="status" className="inventory-time">{status}</small>
          <button className="refresh-button" type="button" onClick={() => void refresh()} disabled={inventoryPending} aria-label="Refresh controller inventory" title={status || 'Refresh inventory'}><RefreshCw size={15} /></button>
          <details className="command-bar__account" onBlur={event => {
            if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false
          }} onKeyDown={event => {
            if (event.key === 'Escape') {
              event.currentTarget.open = false
              event.currentTarget.querySelector('summary')?.focus()
            }
          }}>
            <summary aria-label="Signed in administrator">{session?.username}<ChevronDown size={14} /></summary>
            {account}
          </details>
        </div>
      </header>
      {authError && <div className="session-error" role="alert">{authError}</div>}
      {inventoryError && <div className="session-error" role="alert">Inventory could not refresh. {inventoryError}</div>}
      <main className="page-content" key={networkId}><Outlet /></main>
    </div>
  </div>
}
