import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Button, Section } from '../../components/ui'
import { useControlPlane, type ControllerInventory, type ControllerNode } from '../../lib/control-plane'
import { ErrorMessage, nodeState } from './shared'
import './device-access.css'

export function ownerGrants(inventory: ControllerInventory, userId: string) {
  const teams = new Set(inventory.accessMemberships.filter(member => member.user_id === userId).map(member => member.team_id))
  return [...inventory.resourceGrants, ...inventory.accessGrants].filter(grant =>
    grant.subject_kind === 'team' ? teams.has(grant.subject_id) : grant.subject_id === userId)
}

type Grant = ReturnType<typeof ownerGrants>[number]

export function grantTitle(grant: Grant, inventory: ControllerInventory) {
  if ('resource_id' in grant) {
    const resource = inventory.resources.find(item => item.resource_id === grant.resource_id)
    const service = inventory.services.find(item => item.service_id === grant.service_id)
    const ports = service?.ports.map(port => port.first === port.last ? port.first : port.first + '–' + port.last).join(', ')
    const destination = resource?.target_kind === 'prefix' ? resource.prefix : inventory.nodes.find(item => item.node_id === resource?.node_id)?.name
    return {
      title: (resource?.name ?? grant.resource_id) + ' / ' + (service?.name ?? grant.service_id),
      detail: [destination, service?.protocol.toUpperCase(), ports, !resource?.enabled || !service?.enabled ? 'Disabled or unavailable' : ''].filter(Boolean).join(' · '),
    }
  }
  if (grant.target_kind === 'network') return { title: 'Entire private network', detail: 'All devices and approved subnets, excluding exits' }
  const target = inventory.nodes.find(item => item.node_id === grant.node_id)
  return {
    title: (grant.target_kind === 'exit' ? 'Exit via ' : 'Device · ') + (target?.name ?? grant.node_id),
    detail: !target || nodeState(target).inactive ? 'Target unavailable' : grant.target_kind === 'exit' ? 'Default route' : 'All ports',
  }
}

type Draft = { epoch: number; inherit: boolean; ids: string[] }

export function DeviceAccess({ node, inventory }: { node: ControllerNode; inventory: ControllerInventory }) {
  const { changeConfiguration, refresh, inventoryPending, inventoryError, hasPermission } = useControlPlane()
  const [draft, setDraft] = useState<Draft>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const owner = inventory.accessUsers.find(person => person.user_id === node.user_id)
  if (!owner || !inventory.network) return null
  const epoch = inventory.network.configuration_epoch
  const grants = ownerGrants(inventory, owner.user_id)
  const limit = inventory.deviceLimits?.find(item => item.node_id === node.node_id)
  const inherit = draft?.inherit ?? !limit
  const ids = draft?.ids ?? limit?.grant_ids ?? []
  const included = grants.filter(grant => inherit || ids.includes(grant.grant_id))
  const unavailable = limit?.grant_ids.some(id => !grants.some(grant => grant.grant_id === id))
  const canEdit = hasPermission('acl.manage', node.network_id) && inventory.deviceLimits !== undefined
  const stale = draft && draft.epoch !== epoch
  const unchanged = inherit === !limit && (inherit || (limit?.grant_ids.length === ids.length && ids.every(id => limit.grant_ids.includes(id))))
  const canSave = draft && !stale && !unchanged && !busy && !inventoryPending && !inventoryError && (inherit || ids.length <= 256)
  const summary = inherit ? 'All current and future grants'
    : !included.length ? 'No grants selected'
    : grants.length === 1 ? '1 grant selected' : included.length + ' of ' + grants.length + ' grants selected'

  async function save() {
    if (!canSave) return
    setBusy(true)
    setError('')
    try {
      await changeConfiguration('/v1/admin/nodes/' + node.node_id + '/access', {
        method: 'PUT', body: { inherit, grant_ids: inherit ? [] : ids },
      })
      await refresh()
      setDraft(undefined)
      setSaved(true)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Refresh and check the saved access before retrying.')
    } finally { setBusy(false) }
  }

  return <div className="device-access">
    <Section title="Device access" action={canEdit && !draft && <Button variant={limit && !included.length ? 'primary' : 'secondary'} onClick={() => {
      setDraft({ epoch, inherit: !limit, ids: limit ? included.map(grant => grant.grant_id) : [] })
      setSaved(false)
    }}>Edit access</Button>}>
      <p><Link to={'/users/' + owner.user_id}>{owner.name}</Link> · {owner.enabled ? summary : 'Owner disabled. Grants are inactive.'}</p>
      {draft && <fieldset disabled={busy || stale}>
        <legend className="sr-only">Access for this device</legend>
        <label><input type="radio" name="mode" checked={inherit} onChange={() => setDraft({ ...draft, inherit: true })} />
          <span>Follow owner access<small>Include every current and future personal and team grant.</small></span></label>
        <label><input type="radio" name="mode" checked={!inherit} onChange={() => setDraft({ ...draft, inherit: false })} />
          <span>Only selected grants<small>New grants stay off. Leave all unchecked to block private access. Twingate access stays off in this mode.</small></span></label>
      </fieldset>}
      {unavailable && <p className="signal-warning">A saved grant is no longer assigned to this owner. It can become active again if team membership is restored. Saving removes unavailable selections.</p>}
      {!grants.length && <p>No grants assigned to this owner.</p>}
      {grants.length > 0 && <div className="device-grants">
        {(draft ? grants : included).map(grant => {
          const { title, detail } = grantTitle(grant, inventory)
          const source = grant.subject_kind === 'team' ? 'Team · ' + (inventory.accessTeams.find(team => team.team_id === grant.subject_id)?.name ?? grant.subject_id) : 'Direct'
          const checked = inherit || ids.includes(grant.grant_id)
          const content = <span><strong>{title}</strong><small>{source} · {detail}</small></span>
          return draft ? <label key={grant.grant_id}>
            <input type="checkbox" checked={checked} disabled={inherit || busy || stale} onChange={() => setDraft({ ...draft,
              ids: checked ? ids.filter(id => id !== grant.grant_id) : [...ids, grant.grant_id],
            })} />{content}
          </label> : <div key={grant.grant_id}>{content}</div>
        })}
      </div>}
      {!inherit && included.some(grant => 'target_kind' in grant && grant.target_kind === 'network') &&
        <p className="signal-warning">The network grant includes private destinations even if you uncheck their individual grants.</p>}
      {!draft && owner.enabled && hasPermission('acl.manage', node.network_id) && <p>
        <Link to={'/users/' + owner.user_id + '/grants/new?device=' + node.node_id}>Add a grant for {owner.name}</Link>
      </p>}
      {draft && <p>Only {node.name} changes. Other devices keep their access.</p>}
      {saved && !inventoryError && <p role="status">Access saved. Devices apply the change when they refresh their policy.</p>}
      {!inventory.deviceLimits && <p>Upgrade the controller database to enable individual device limits.</p>}
      <ErrorMessage value={stale ? 'The network changed. Cancel and review the latest grants.' : !inherit && ids.length > 256 ? 'Select up to 256 grants.' : error} />
      <div className="button-row">{draft ? <>
        <Button disabled={!canSave} variant="primary" onClick={() => void save()}>{busy ? 'Saving…' : 'Save device access'}</Button>
        <Button variant="quiet" disabled={busy} onClick={() => { setDraft(undefined); setError('') }}>Cancel</Button>
      </> : <Button to={'/access/check?device=' + node.node_id}>Check access</Button>}</div>
    </Section>
  </div>
}
