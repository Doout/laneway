import { useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { z } from 'zod'
import { Button, Field, FormStack } from '../../components/ui'
import { zIdentifier, zTrafficSelector, zUint64, zUnixSeconds } from '../../generated/management-v1/generated/zod.gen'
import { useControlPlane, type ControllerInventory } from '../../lib/control-plane'
import { grantTitle } from './DeviceAccess'
import { ErrorMessage, aclRuleLabel, nodeState, time } from './shared'

const policy = z.object({
  configuration_epoch: zUint64,
  action: z.enum(['accept', 'deny', 'unknown']),
  default_result: z.boolean(),
  destination_node_id: z.union([zIdentifier, z.literal('')]),
  destination_ip: z.string(),
  matched_rule_id: zIdentifier.optional(),
  trace: z.array(z.object({
    rule_id: zIdentifier, action: z.enum(['accept', 'deny']), priority: z.int(), matched: z.boolean(),
  })),
})
const diagnostics = z.object({
  policy, checked_at_unix_seconds: zUnixSeconds, reachability: z.literal('unknown'),
  findings: z.array(z.object({ category: z.string(), code: z.string(), summary: z.string(), evidence: z.string(), next_step: z.string().optional() })),
})
const comparison = z.object({ current: policy, proposed: policy, scope: z.literal('manual_acl_with_current_managed_access') })

function Decision({ label, result, inventory }: { label: string; result: z.infer<typeof policy>; inventory: ControllerInventory }) {
  const node = inventory.nodes.find(item => item.node_id === result.destination_node_id)
  return <section>
    <h3>{label} · {result.action === 'accept' ? 'Allowed by policy' : result.action === 'deny' ? 'Denied by policy' : 'Decision unavailable'}</h3>
    {node && <p>Destination node <Link to={`/nodes/${node.node_id}`}>{node.name}</Link></p>}
    {result.default_result && <p>No rule matched. The default policy applies.</p>}
    {result.trace.length > 0 && <ol>{result.trace.map(entry => {
      const rule = inventory.aclRules.find(item => item.rule_id === entry.rule_id)
      const grant = inventory.accessGrants.find(item => item.grant_id === entry.rule_id) ?? inventory.resourceGrants.find(item => item.grant_id === entry.rule_id)
      return <li key={entry.rule_id}>{rule ? <Link to={`/access/${rule.rule_id}`}>{aclRuleLabel(rule)}</Link> : <span title={entry.rule_id}>{grant ? grantTitle(grant, inventory).title : 'Managed access policy'}</span>}
        {' · '}{entry.action} · {entry.matched ? 'Matched' : 'Skipped'}</li>
    })}</ol>}
  </section>
}

export function AccessCheck({ inventory }: { inventory: ControllerInventory }) {
  const { request, hasPermission, captureSessionBinding, isSessionBindingCurrent } = useControlPlane()
  const [params] = useSearchParams()
  const [result, setResult] = useState<{ snapshot: ControllerInventory; check: z.infer<typeof diagnostics>; proposed?: z.infer<typeof policy> }>()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const canCompare = inventory.aclRules.length > 0 && inventory.aclRules.length < 1000 && inventory.aclRules.every(rule => zTrafficSelector.safeParse(rule.selector).success)
  const current = result?.snapshot === inventory ? result : undefined
  async function checkAccess(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const binding = captureSessionBinding()
    const network = inventory.network
    if (pending || !binding || !network || binding.networkId !== network.network_id) return
    const form = new FormData(event.currentTarget)
    const flow = {
      source_node_id: form.get('source'), destination_ip: String(form.get('ip')).trim(),
      protocol: form.get('protocol'), destination_port: Number(form.get('port')),
    }
    const toggle = form.get('rule')
    const prefix = `/v1/admin/networks/${network.network_id}`
    setPending(true)
    setError('')
    setResult(undefined)
    try {
      const check = diagnostics.parse(await request(`${prefix}/diagnostics`, { method: 'POST', body: flow }))
      if (!isSessionBindingCurrent(binding)) return
      if (check.policy.configuration_epoch && check.policy.configuration_epoch !== network.configuration_epoch) {
        throw new Error('The policy changed. Refresh and check again.')
      }
      let proposed
      if (toggle && canCompare && check.policy.action !== 'unknown') {
        const rules = inventory.aclRules.map(({ rule_id, priority, action, selector, enabled, description }) => ({
          rule_id, priority, action, selector, description, enabled: rule_id === toggle ? !enabled : enabled,
        }))
        const preview = comparison.parse(await request(`${prefix}/policy-preview`, { method: 'POST', body: { flow, proposed_rules: rules } }))
        if (preview.current.configuration_epoch !== network.configuration_epoch || preview.proposed.configuration_epoch !== network.configuration_epoch ||
            preview.current.action !== check.policy.action || preview.current.destination_node_id !== check.policy.destination_node_id ||
            preview.current.matched_rule_id !== check.policy.matched_rule_id) throw new Error('The result changed. Refresh and check again.')
        proposed = preview.proposed
      }
      if (isSessionBindingCurrent(binding)) setResult({ snapshot: inventory, check, proposed })
    } catch (cause) {
      setError(cause instanceof Error && !(cause instanceof z.ZodError) ? cause.message : 'The controller returned an invalid result.')
    } finally { setPending(false) }
  }
  const devices = inventory.nodes.filter(node => !nodeState(node).inactive)
  if (!devices.length) return <p>Checking access requires an active device. {inventory.network && hasPermission('enrollment.issue', inventory.network.network_id) && <Link to="/nodes/new">Add device</Link>}</p>
  return <section className="check-access">
    <h2>Check a private connection</h2>
    <p>Check policy and routing without contacting the service. Open the service from the device to verify the connection.</p>
    <FormStack onSubmit={checkAccess}>
      <fieldset disabled={pending} onChange={() => { setResult(undefined); setError('') }} className="traffic-fields">
        <Field label="Source device"><select required name="source" defaultValue={devices.find(device => device.node_id === params.get('device'))?.node_id ?? ''}>
          <option value="">Choose a device</option>
          {devices.map(node => <option key={node.node_id} value={node.node_id}>{node.name} · {node.ipv4_address ?? node.node_id}</option>)}
        </select></Field>
        <Field label="Destination IP"><input required name="ip" autoComplete="off" /></Field>
        <Field label="Protocol"><select name="protocol"><option value="tcp">TCP</option><option value="udp">UDP</option></select></Field>
        <Field label="Port"><input name="port" type="number" min={1} max={65535} required defaultValue={443} /></Field>
        {canCompare && <Field label="Preview a change"><select name="rule">
          <option value="">Current rules only</option>
          {inventory.aclRules.map(rule => <option value={rule.rule_id} key={rule.rule_id}>{rule.enabled ? 'Disable' : 'Enable'} {aclRuleLabel(rule)}</option>)}
        </select></Field>}
      </fieldset>
      <Button disabled={pending} type="submit">{pending ? 'Checking…' : 'Check access'}</Button>
    </FormStack>
    <ErrorMessage value={error} />
    {current && <div aria-live="polite">
      <p>Checked {time(current.check.checked_at_unix_seconds)} · Reachability unverified</p>
      <Decision label="Current" result={current.check.policy} inventory={inventory} />
      {current.proposed && <Decision label="Preview" result={current.proposed} inventory={inventory} />}
      {current.check.findings.map(finding => <details key={finding.code}>
        <summary>{finding.summary}</summary><p>{finding.evidence}</p><p>{finding.next_step}</p>
      </details>)}
    </div>}
  </section>
}
