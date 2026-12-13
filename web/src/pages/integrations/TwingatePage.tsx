import { InstanceTabs } from '../../components/InstanceNavigation'
import { useEffect, useState, type FormEvent } from 'react'
import { ArrowLeft, ChevronDown, Plug, Settings2 } from 'lucide-react'
import { Button, Callout, Field, FormStack, PageHeader, Status } from '../../components/ui'
import { useControlPlane } from '../../lib/control-plane'
import { TwingateGateway } from './TwingateGateway'
import './twingate.css'

const endpoint = '/v1/admin/integrations/twingate'

type TwingateConnection = { tenant: string | null; verified_at_unix_seconds: number | null }
type TwingateConnectionRequest = { tenant: string; api_token: string }

type Action = 'save' | 'test' | 'disconnect'

const actionMessages = {
  save: 'Connection verified and saved.',
  test: 'Connection verified.',
  disconnect: 'Twingate disconnected.',
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'Twingate setup could not be completed.'
}

export function TwingatePage() {
  const { request } = useControlPlane()
  const [connection, setConnection] = useState<TwingateConnection>()
  const [tenant, setTenant] = useState('')
  const [apiToken, setApiToken] = useState('')
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [action, setAction] = useState<Action>()
  const [loadAttempt, setLoadAttempt] = useState(0)
  const [loadError, setLoadError] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [connectionRevision, setConnectionRevision] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    void request<TwingateConnection>(endpoint, { signal: controller.signal }).then((saved) => {
      if (controller.signal.aborted) return
      setConnection(saved)
      setTenant(saved.tenant ?? '')
    }).catch((failure: unknown) => {
      if (!controller.signal.aborted) setLoadError(errorMessage(failure))
    })
    return () => controller.abort()
  }, [loadAttempt, request])

  async function apply(next: Action, body?: TwingateConnectionRequest) {
    setAction(next)
    setError('')
    setNotice('')
    try {
      const path = next === 'test' ? endpoint + '/test' : endpoint
      const method = { save: 'PUT', test: 'POST', disconnect: 'DELETE' }[next]
      const saved = await request<TwingateConnection>(path, { method, body })
      setConnection(saved)
      if (next !== 'test') {
        setSettingsOpen(false)
        setConnectionRevision((current) => current + 1)
        setTenant(saved.tenant ?? '')
        setApiToken('')
      }
      setNotice(actionMessages[next])
    } catch (failure) {
      setError(errorMessage(failure))
    } finally {
      setAction(undefined)
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!tenant.trim() || !apiToken.trim() || action) return
    void apply('save', { tenant: tenant.trim(), api_token: apiToken.trim() })
  }

  const verifiedAt = connection?.verified_at_unix_seconds != null
    ? new Date(connection.verified_at_unix_seconds * 1000) : undefined

  return <div className="twingate-page">
    <PageHeader title="Twingate" action={<Button to="/settings" variant="quiet"><ArrowLeft size={15} aria-hidden="true" />Settings</Button>} />
    <InstanceTabs group="resources" />
    {loadError ? <div className="twingate-feedback" role="alert">
      <Callout tone="danger">{loadError}</Callout>
      <Button onClick={() => { setLoadError(''); setLoadAttempt(loadAttempt + 1) }}>Retry</Button>
    </div> : !connection ? <p role="status">Loading Twingate connection…</p> : <>
      <section aria-labelledby="twingate-connection-title" className="twingate-connection">
        <div className="twingate-connection__summary">
          <span className="twingate-connection__icon" aria-hidden="true"><Plug size={19} /></span>
          <div className="twingate-connection__identity">
            <h2 id="twingate-connection-title">{connection.tenant ? connection.tenant + '.twingate.com' : 'Connect a Twingate network'}</h2>
            <div className="twingate-connection__meta">
              <Status tone={connection.tenant ? 'positive' : 'muted'}>{connection.tenant ? 'Saved' : 'Disconnected'}</Status>
              {verifiedAt && <span>Last verified <time dateTime={verifiedAt.toISOString()}>{verifiedAt.toLocaleString()}</time></span>}
            </div>
          </div>
          {connection.tenant && <Button className="twingate-settings" aria-label="Connection settings" title="Connection settings" aria-expanded={settingsOpen} aria-controls="twingate-settings" onClick={() => setSettingsOpen(!settingsOpen)}>
            <Settings2 className="twingate-settings__icon" size={17} aria-hidden="true" /><span>Connection settings</span><ChevronDown className="twingate-settings__chevron" size={14} aria-hidden="true" />
          </Button>}
        </div>
        <div id="twingate-settings" hidden={Boolean(connection.tenant) && !settingsOpen}><FormStack onSubmit={save}>
          <Field label="Twingate network" hint="Enter the name before .twingate.com.">
            <input autoCapitalize="none" autoComplete="off" disabled={Boolean(action)} maxLength={63} onChange={(event) => setTenant(event.target.value)} placeholder="acme" required spellCheck={false} value={tenant} />
          </Field>
          <Field label={connection.tenant ? 'New API token' : 'API token'} hint={<>Create a token under Settings → API in Twingate. Select <strong>Read only</strong> for inventory or <strong>Read, Write &amp; Provision</strong> for the Twingate bridge. <a href="https://www.twingate.com/docs/api-overview#getting-started" rel="noreferrer" target="_blank">Token setup guide</a></>}>
            <input autoComplete="new-password" disabled={Boolean(action)} maxLength={4096} onChange={(event) => setApiToken(event.target.value)} required type="password" value={apiToken} />
          </Field>
          {connection.tenant && <p className="twingate-gateway__description">You can replace the token for this network. Remove the bridge before switching networks or disconnecting Twingate.</p>}
          <div className="button-row">
            <Button disabled={Boolean(action) || !tenant.trim() || !apiToken.trim()} type="submit" variant="primary">{action === 'save' ? 'Testing and saving…' : 'Test and save'}</Button>
            {connection.tenant ? <>
              <Button disabled={Boolean(action)} onClick={() => void apply('test')}>{action === 'test' ? 'Testing…' : 'Test saved connection'}</Button>
              <Button disabled={Boolean(action)} onClick={() => void apply('disconnect')} variant="quiet">{action === 'disconnect' ? 'Disconnecting…' : 'Disconnect'}</Button>
            </> : null}
          </div>
        </FormStack></div>
        {error && <div className="twingate-connection__feedback" role="alert"><Callout tone="danger">{error}</Callout></div>}
        {notice && <p className="twingate-connection__feedback" role="status">{notice}</p>}
      </section>
      {connection.tenant && <TwingateGateway key={connectionRevision} />}
    </>}
  </div>
}
