import { expect, test } from 'vitest'
import type { EndpointStatus } from '../../generated/management-v1/generated/types.gen'
import { currentReport } from './Activation'
import { readAuditPage } from '../../lib/control-plane'

test('local expiry removes health even when the controller stops responding', () => {
  const item: EndpointStatus = {
    network_id: '1'.repeat(32), node_id: '2'.repeat(32), node_name: 'Laptop',
    authoritative_configuration_epoch: 1, freshness: 'current', last_reported_at_unix_seconds: 100,
    expires_at_unix_seconds: 110, report: {
      configuration_epoch: 1, platform: 'darwin', product_version: '1.0.0', valid_for_seconds: 10,
      certificate_state: 'healthy', configuration_state: 'current', route_state: 'ready',
      carrier_state: 'direct', selected_exit_state: 'not_selected', cleanup_failure_count: 0,
    },
  }
  expect(currentReport(item, 109)).toEqual(item.report)
  expect(currentReport(item, 110)).toBeUndefined()
  expect(currentReport(item, 99)).toBeUndefined()
  expect(currentReport({ ...item, freshness: 'node_inactive' }, 109)).toBeUndefined()
})

test('audit navigation rejects foreign records, missing recovery actors and stalled cursors', async () => {
  const net = '1'.repeat(32)
  const event = { event_id: '2'.repeat(32), network_id: net, actor_kind: 'system', action: 'test', target_type: 'node', details: {}, created_at_unix_seconds: 5 }
  const read = (record: unknown, next_cursor?: string) => readAuditPage(async <T>() => ({ events: [record], next_cursor }) as T, net, 'cursor')
  await expect(read(event, 'cursor')).rejects.toThrow(/advance/)
  await expect(read({ ...event, network_id: '4'.repeat(32) })).rejects.toThrow(/outside/)
  await expect(read({ ...event, actor_kind: 'recovery_grant' })).rejects.toThrow(/invalid/)
})
