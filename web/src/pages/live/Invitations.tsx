import { useState } from 'react'
import { Button } from '../../components/ui'
import { zInvitationPage } from '../../generated/management-v1/generated/zod.gen'
import type { InvitationPage } from '../../generated/management-v1/generated/types.gen'
import { useControlPlane } from '../../lib/control-plane'
import { ErrorMessage, time } from './shared'

export function Invitations({ network }: { network: string }) {
  const { inventory, request, hasPermission } = useControlPlane()
  const [page, setPage] = useState<InvitationPage>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function load(after?: string, revoke?: string) {
    if (busy) return
    setBusy(true)
    setError('')
    setPage(undefined)
    try {
      if (revoke) await request(`/v1/admin/enrollment-tokens/${revoke}/revoke`, { method: 'POST' })
      const query = new URLSearchParams({ limit: '25' })
      if (after) query.set('after', after)
      const data = zInvitationPage.safeParse(await request(`/v1/admin/networks/${network}/enrollment-tokens?${query}`))
      if (!data.success || data.data.tokens.some(token => token.network_id !== network) ||
        (data.data.next_after && (data.data.next_after === after || data.data.next_after !== data.data.tokens.at(-1)?.token_id))) {
        throw new Error('Invalid invitation list. Refresh before making changes.')
      }
      setPage(data.data)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Refresh to check invitation status.')
    } finally {
      setBusy(false)
    }
  }

  return <details className="people-disclosure" onToggle={event => {
    if (event.currentTarget.open) void load()
  }}>
    <summary>Enrollment invitations</summary>
    <p>Includes device and user invitations in this network. Cancelled invitations remain in the audit log.</p>
    <ErrorMessage value={error} />
    {page?.tokens.map(token => {
      const user = inventory?.accessUsers.find(item => item.user_id === token.user_id)
      const name = token.requested_name || token.token_id
      const pending = token.state === 'pending' && token.expires_at_unix_seconds > Date.now() / 1000
      return <div className="access-grant-row" key={token.token_id}>
        <span><strong>{name}</strong>
          <small>{user?.name ?? token.user_id ?? 'Unassigned'} · {token.enrollment_class} · {token.token_id}</small>
          <small>{token.state === 'consumed' ? `Used ${time(token.consumed_at_unix_seconds)}` : `${pending ? 'Expires' : 'Expired'} ${time(token.expires_at_unix_seconds)}`}</small>
        </span>
        {pending && hasPermission('enrollment.issue', network) && <Button variant="danger" onClick={() => {
          if (window.confirm(`Cancel the unused invitation for ${name}?`)) void load(undefined, token.token_id)
        }}>Cancel invitation</Button>}
      </div>
    })}
    {page?.tokens.length === 0 && <p>No invitations found.</p>}
    <div className="button-row">
      <Button disabled={busy} onClick={() => void load()}>{busy ? 'Loading invitations…' : 'Refresh invitations'}</Button>
      {page?.next_after && <Button onClick={() => void load(page.next_after)}>Next invitations</Button>}
    </div>
  </details>
}
