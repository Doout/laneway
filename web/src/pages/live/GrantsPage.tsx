import { useState } from 'react'
import { Link } from 'react-router-dom'
import { ChevronRight, Plus, Users } from 'lucide-react'
import { InstanceTabs } from '../../components/InstanceNavigation'
import { Button, Field, PageHeader } from '../../components/ui'
import { useControlPlane } from '../../lib/control-plane'
import { AccessCheck } from './AccessCheck'
import { AccessGrantRow } from './PeoplePages'

export function GrantsPage() {
  const { inventory, hasPermission } = useControlPlane()
  const [adding, setAdding] = useState(false)
  const [target, setTarget] = useState('')
  if (!inventory?.network) return null
  const grants = [...inventory.resourceGrants, ...inventory.accessGrants]
  const people = inventory.accessUsers.filter(user => user.enabled)
  const canAdd = hasPermission('acl.manage', inventory.network.network_id)
  const choices = [
    ...people.map(person => ({ name: person.name, url: '/users/' + person.user_id, type: 'Person' })),
    ...inventory.accessTeams.map(team => ({ name: team.name, url: '/teams/' + team.team_id, type: 'Team' })),
  ]
  const selection = choices.find(choice => choice.url === target)
  return <div className="people-record">
    <PageHeader title="Access" action={canAdd && !adding ? <Button variant="primary" onClick={() => setAdding(true)}><Plus size={16} />Grant access</Button> : undefined} />
    <InstanceTabs group="access" />
    {adding && <>
      {choices.length ? <Field label="Person or team">
        <select value={target} onChange={event => setTarget(event.target.value)}>
          <option value="">Choose who needs access</option>
          {choices.map(choice => <option key={choice.url} value={choice.url}>{choice.name} · {choice.type}</option>)}
        </select>
      </Field> : <p><Link to="/users/new">Add a person</Link> or <Link to="/teams/new">create a team</Link> to grant access.</p>}
      <div className="button-row">
        {selection && <Button variant="primary" to={selection.url + '/grants/new'}>Choose access</Button>}
        <Button onClick={() => setAdding(false)} variant="quiet">Cancel</Button>
      </div>
    </>}
    {!grants.length && <p>No grants for people or teams. Traffic rules may still apply to devices.</p>}
    {grants.map(grant => {
      const person = grant.subject_kind === 'user'
      const subject = person ? inventory.accessUsers.find(item => item.user_id === grant.subject_id) : inventory.accessTeams.find(item => item.team_id === grant.subject_id)
      return <Link className="instance-row" key={grant.grant_id} to={(person ? '/users/' : '/teams/') + grant.subject_id}>
        <Users size={18} /><div><strong>{subject?.name ?? 'Unknown account'}</strong>
          <AccessGrantRow grant={grant} inventory={inventory} /></div><ChevronRight size={16} />
      </Link>
    })}
  </div>
}

export function CheckPage() {
  const { inventory } = useControlPlane()
  return <div className="people-record">
    <PageHeader title="Access" />
    <InstanceTabs group="access" />
    {inventory && <AccessCheck inventory={inventory} />}
  </div>
}
