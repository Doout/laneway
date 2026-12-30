import { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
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

  return <details open className="people-disclosure" onToggle={event => {
    if (event.currentTarget.open) void load()
  }}>
    <summary>Enrollment invitations</summary>
    <p>Includes device and user invitations in this network. Cancelled invitations remain in the audit log.</p>
    <ErrorMessage value={error} />
    {page?.tokens.slice().sort((a,b) => Number(b.state === 'pending') - Number(a.state === 'pending')).map(token => {
      const user = inventory?.accessUsers.find(item => item.user_id === token.user_id)
      const name = token.requested_name || token.token_id
      const pending = token.state === 'pending' && token.expires_at_unix_seconds > Date.now() / 1000
      return <div className="access-grant-row" key={token.token_id}>
        <span><strong>{name}</strong>
          <small>{user?.name ?? token.user_id ?? 'Unassigned'} · {token.enrollment_class}</small>
          <small>{token.state === 'consumed' ? `Used ${time(token.consumed_at_unix_seconds)}` : `${pending ? 'Expires' : 'Expired'} ${time(token.expires_at_unix_seconds)}`}</small>
        </span>
        {token.state === 'consumed' && token.node_id && <DeviceLink id={token.node_id} />}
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

export function InvitationStatus({ id, expires, restricted }: { id: string; expires: number; restricted?: boolean }) {
  const { inventory, hasPermission, request, refresh } = useControlPlane()
  const network = inventory?.network?.network_id
  const waiting = 'Waiting for the device to join…'
  const [status, setStatus] = useState(waiting)
  const [device, setDevice] = useState<string>()
  const canRead = network && hasPermission('node.read', network)
  useEffect(() => {
    if (!canRead) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    async function check() {
      try {
        let cursor = ''
        let record: InvitationPage['tokens'][number] | undefined
        do {
          const query = new URLSearchParams({ limit: '250' })
          if (cursor) query.set('after', cursor)
          const page = zInvitationPage.parse(await request('/v1/admin/networks/' + network + '/enrollment-tokens?' + query, { signal: controller.signal }))
          if (controller.signal.aborted) return
          if (page.tokens.some(item => item.network_id !== network)) throw new Error()
          record = page.tokens.find(item => item.token_id === id)
          if (page.next_after && (page.next_after !== page.tokens.at(-1)?.token_id || (cursor && cursor <= page.next_after))) throw new Error()
          cursor = page.next_after ?? ''
        } while (!record && cursor && cursor > id)
        if (!record) {
          setStatus('Invitation no longer available. Check People → Invitations.')
          return
        }
        if (record.state === 'consumed') {
          setStatus('Device enrolled. Check its connection and access.')
          setDevice(record.node_id)
          await refresh()
          return
        }
        if (record.state === 'expired' || expires <= Date.now() / 1000) return setStatus('Invitation expired.')
        setStatus(waiting)
      } catch {
        if (controller.signal.aborted) return
        setStatus('Invitation status unavailable. Check Invitations in People.')
        if (expires <= Date.now() / 1000) return
      }
      timer = setTimeout(check, 10000)
    }
    void check()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [id, expires, request, network, canRead, refresh])
  return canRead ? <div className="invitation-progress">
    <p role="status">{status}{!device && restricted && status === waiting && ' It will start with no grants. Review its access here after it joins.'}</p>
    {device ? <DeviceLink id={device} /> : hasPermission('acl.read', network) && <Link to="/invitations">View invitations</Link>}
  </div> : null
}

function DeviceLink({ id }: { id: string }) {
  const { inventory, refresh, hasPermission } = useControlPlane()
  const node = inventory?.nodes.find(item => item.node_id === id)
  return <Link className="button button--secondary" to={'/nodes/' + id} onClick={() => { if (!node) void refresh() }}>
    {node?.user_id && hasPermission('acl.read', node.network_id) ? 'Review device access' : 'View device'}
  </Link>
}
