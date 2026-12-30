import { useEffect, useState } from 'react'
import { useControlPlane } from '../../lib/control-plane'
import type { NodeLocation } from '../../generated/management-v1/generated/types.gen'
import { Status } from '../../components/ui'
import { time } from './shared'

export function useNodePresence(networkIds: string[]) {
  const { request, inventory } = useControlPlane()
  const [records, setRecords] = useState<Record<string, NodeLocation>>({})
  const [unavailable, setUnavailable] = useState(true)
  const key = networkIds.join(',')
  useEffect(() => {
    if (!key) return
    let active = true
    let pending = false
    const refresh = async () => {
      if (pending) return
      pending = true
      try {
        const results = await Promise.all(key.split(',').filter(Boolean).map(id => request<{ node_locations: NodeLocation[] }>(`/v1/admin/networks/${id}/node-locations?limit=1000`)))
        if (active) { setRecords(Object.fromEntries(results.flatMap(result => result.node_locations).map(value => [value.node_id, value]))); setUnavailable(false) }
      } catch { if (active) setUnavailable(true) }
      finally { pending = false }
    }
    void refresh()
    const interval = setInterval(() => { void refresh() }, 15000)
    return () => { active = false; clearInterval(interval) }
  }, [key, request, inventory?.refreshedAt])
  return { records, unavailable }
}

export function presenceLabel(record?: NodeLocation, unavailable = false, now = Date.now() / 1000) {
  if (unavailable) return 'Status unavailable'
  if (record?.identity_active === false) return 'Offline'
  if (!record?.last_seen_unix_seconds) return 'No heartbeat'
  const age = now - record.last_seen_unix_seconds
  if (!Number.isFinite(age) || age < 0 || typeof record.online !== 'boolean') return 'Status unavailable'
  return record.online && age < 360 ? 'Online' : 'Offline'
}

export function NodePresence({ record, unavailable, compact }: { record?: NodeLocation; unavailable: boolean; compact?: boolean }) {
  const label = presenceLabel(record, unavailable)
  return <><Status tone={label === 'Online' ? 'positive' : 'muted'}>{label}</Status>
    {!unavailable && record?.identity_active === false && <small>Node credentials inactive</small>}
    {!unavailable && record?.last_seen_unix_seconds ? <small>Last seen {time(record.last_seen_unix_seconds)}</small> : null}
    {!unavailable && !compact && record?.public_ip && <small>Public IP <code>{record.public_ip}</code></small>}</>
}
