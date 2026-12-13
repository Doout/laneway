import { ArrowUpRight, MonitorDot, RadioTower, Route, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'

type Counts = {
  nodes?: number
  routes?: number
  relays?: number
  rules?: number
  allowed?: number
  live: boolean
}

export function InventorySummary({ nodes, routes, relays, rules, allowed, live }: Counts) {
  const metrics = [
    { label: 'Current nodes', icon: MonitorDot, count: nodes, to: live ? '/networks?view=nodes' : '/nodes' },
    { label: live ? 'Current routes' : 'Routes', icon: Route, count: routes, to: '/routes' },
    { label: 'Enabled relays', icon: RadioTower, count: relays, to: '/infrastructure' },
    { label: 'Enabled rules', icon: ShieldCheck, count: rules, to: '/access' },
  ]
  return <section className="inventory-summary" aria-label="Network inventory summary">
    {metrics.map(({ label, count, icon: Icon, to }) => {
      if (count === undefined) return <div key={to}><span>{label}</span><strong>—</strong><small>Not authorized</small></div>
      return <Link key={to} to={to}>
        <span><Icon size={16} aria-hidden="true" />{label}</span>
        <strong>{count}</strong>
        {to === '/access' && count > 0 && allowed !== undefined && <small>{allowed} allow</small>}
        <ArrowUpRight aria-hidden="true" size={15} />
      </Link>
    })}
  </section>
}
