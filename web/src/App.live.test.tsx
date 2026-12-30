import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import * as macInvitations from './lib/mac-invitation'
import { App } from './App.live'
import { ControlPlaneProvider } from './lib/control-plane'

const networkId = '3'.repeat(32)
function response(body: unknown, status = 200) { return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }) }
function session(permissions: string[], overrides: Record<string, unknown> = {}) { const now = Math.floor(Date.now() / 1000); return { principal_id: '1'.repeat(32), username: 'auditor', role: 'auditor', permissions, all_networks: false, network_ids: [networkId], session_id: '2'.repeat(32), idle_lifetime_seconds: 1800, idle_expires_at_unix_seconds: now + 1800, absolute_expires_at_unix_seconds: now + 3600, csrf_token: 'c'.repeat(43), ...overrides } }
function managementResponse(body: unknown) { const now = Math.floor(Date.now() / 1000); return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json', 'X-Laneway-Session-ID': '2'.repeat(32), 'X-Laneway-Session-Idle-Expires-At': String(now + 1800), 'X-Laneway-Session-Absolute-Expires-At': String(now + 3600) } }) }
function renderPath(path: string) { return render(<ControlPlaneProvider><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></ControlPlaneProvider>) }

describe('shipped live application authorization', () => {
  afterEach(() => { cleanup(); vi.unstubAllEnvs(); vi.unstubAllGlobals() })

  it('redeems a setup invite only when the new administrator submits the form', async () => {
    vi.stubEnv('MODE', 'live')
    const grant = 'a'.repeat(43)
    let complete = false
    const requests = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response({}, 401))
      if (path.endsWith('/auth/state')) return Promise.resolve(response({ state: complete ? 'sign_in' : 'bootstrap_required' }))
      if (path === '/v1/admin/auth/bootstrap') {
        expect(init?.method).toBe('POST')
        expect(JSON.parse(String(init?.body))).toEqual({ username: 'new-owner', password: 'fixture-owner-password', grant })
        complete = true
        return Promise.resolve(new Response(null, { status: 204 }))
      }
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', requests)
    renderPath('/setup#invite=' + grant)
    await screen.findByRole('heading', { name: 'Set up your administrator account' })
    expect(requests.mock.calls.some(([input]) => String(input).endsWith('/auth/bootstrap'))).toBe(false)
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'new-owner' } })
    fireEvent.change(screen.getByLabelText('Password', { exact: true }), { target: { value: 'fixture-owner-password' } })
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'fixture-owner-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create administrator account' }))
    expect(await screen.findByRole('heading', { name: 'Sign in to Laneway' })).toBeVisible()
  })

  it('denies a direct mutation route and omits unrelated navigation', async () => {
    vi.stubEnv('MODE', 'live')
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'route.read'])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes('/routes?')) return Promise.resolve(managementResponse({ routes: [] }))
      throw new Error(`Unexpected request ${path}`)
    }))
    renderPath('/routes/new')
    expect(await screen.findByRole('heading', { name: 'Access denied' })).toBeVisible()
    expect(screen.queryByRole('link', { name: 'Networks' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Security' })).not.toBeInTheDocument()
  })

  it.each([
    { path: '/infrastructure', followLink: true },
    { path: '/integrations/twingate', followLink: false },
  ])('shows Twingate under Resources from $path', async ({ path, followLink }) => {
    vi.stubEnv('MODE', 'live')
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'integration.manage'], { username: 'owner', role: 'owner', all_networks: true, network_ids: [] })))
      if (url.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [] }))
      if (url.endsWith('/admin/integrations/twingate')) return Promise.resolve(managementResponse({ tenant: null, verified_at_unix_seconds: null }))
      throw new Error(`Unexpected request ${url}`)
    }))

    renderPath(path)
    if (followLink) {
      expect(await screen.findByRole('heading', { name: 'Network integrations' })).toBeVisible()
      const link = screen.getByRole('link', { name: /^Twingate/ })
      expect(link).toHaveAttribute('href', '/infrastructure/integrations/twingate')
      fireEvent.click(link)
    }
    expect(await screen.findByLabelText('Twingate network')).toBeVisible()
    const nav = screen.getByRole('navigation', { name: 'Primary navigation' })
    expect(within(nav).getByRole('link', { name: 'Resources' })).toHaveAttribute('aria-current', 'page')
    expect(within(nav).queryByRole('link', { name: 'Twingate' })).not.toBeInTheDocument()
  })

  it('lists saved Twingate resources, carries the cursor, and lets owners select rows', async () => {
    vi.stubEnv('MODE', 'live')
    const endpoint = '/v1/admin/integrations/twingate'
    const fixture = {
      id: 'resource-1', name: 'Registry', alias: 'registry.internal',
      address: { value: '10.22.0.5' }, remote_network: { name: 'Lab' }, active: true, kind: 'NetworkResource',
      protocols: { tcp: { policy: 'RESTRICTED', ports: [{ start: 443, end: 443 }] }, udp: { policy: 'RESTRICTED', ports: [] }, allow_icmp: false },
    }
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/auth/session')) return Promise.resolve(response(session(['integration.manage'], { username: 'owner', role: 'owner', all_networks: true, network_ids: [] })))
      if (url === endpoint) return Promise.resolve(managementResponse({ tenant: 'team', verified_at_unix_seconds: 1_700_000_000 }))
      if (url === endpoint + '/gateway') return Promise.resolve(managementResponse({
        state: 'disabled', gateway_id: null, network_id: null, client_node_id: null,
        resource_id: null, destination: null, tcp_port: null, runtime_available: false, detail: null,
      }))
      if (url === endpoint + '/resources') return Promise.resolve(managementResponse({ resources: [fixture], total_count: 2, next_cursor: 'opaque+/=' }))
      if (url === endpoint + '/resources?after=opaque%2B%2F%3D') return Promise.resolve(managementResponse({
        resources: [{ ...fixture, id: 'resource-2', name: 'Analytics', active: false }], total_count: 2, next_cursor: null,
      }))
      throw new Error(`Unexpected request ${url}`)
    }))

    renderPath('/infrastructure/integrations/twingate')
    expect(await screen.findByText('Registry')).toBeVisible()
    expect(screen.getByText('10.22.0.5')).toBeVisible()
    expect(screen.getByText('TCP 443')).toBeVisible()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Registry' }))
    expect(screen.getByRole('button', { name: 'Copy 1 selected' })).toBeVisible()

    fireEvent.click(screen.getByRole('button', { name: 'Next page' }))
    expect(await screen.findByText('Analytics')).toBeVisible()
    expect(screen.getByText('Inactive')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Next page' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Previous page' }))
    expect(await screen.findByRole('checkbox', { name: 'Select Registry' })).toBeChecked()
  })

  it('hides network integrations from administrators without integration access', async () => {
    vi.stubEnv('MODE', 'live')
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list'])))
      if (url.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [] }))
      throw new Error(`Unexpected request ${url}`)
    }))

    renderPath('/infrastructure')
    expect(await screen.findByRole('heading', { name: 'Network and relays' })).toBeVisible()
    expect(screen.queryByRole('heading', { name: 'Network integrations' })).not.toBeInTheDocument()
  })

  it('rejects an inventory record whose network provenance differs from the selected scope', async () => {
    vi.stubEnv('MODE', 'live')
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'node.read'])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes('/nodes?')) return Promise.resolve(managementResponse({ nodes: [{ node_id: '4'.repeat(32), network_id: '5'.repeat(32), name: 'foreign-node', enabled_capabilities: 0, created_at_unix_seconds: 1_700_000_000, enrollment_class: 'durable' }] }))
      throw new Error(`Unexpected request ${path}`)
    }))
    renderPath('/networks')
    await waitFor(() => expect(screen.getByText('Controller returned inventory outside the selected network scope.')).toBeVisible())
    expect(screen.queryByText('foreign-node')).not.toBeInTheDocument()
  })

  it.each([
    {
      page: 'nodes', path: '/networks?view=nodes', permission: 'node.read', inventoryPath: '/nodes?', responseKey: 'nodes',
      records: [
        { node_id: '4'.repeat(32), network_id: networkId, name: 'healthy-node', enabled_capabilities: 0, created_at_unix_seconds: 1_700_000_000, enrollment_class: 'durable' },
        { node_id: '5'.repeat(32), network_id: networkId, name: 'expired-node', enabled_capabilities: 0, created_at_unix_seconds: 1_700_000_000, enrollment_class: 'ephemeral', lease_expires_at_unix_seconds: 1 },
      ],
      visible: 'healthy-node', hidden: 'expired-node', filter: 'Current only',
    },
    {
      page: 'users', path: '/users', permission: 'acl.read', inventoryPath: '/access-subjects', responseKey: 'users',
      records: [
        { user_id: '4'.repeat(32), network_id: networkId, name: 'active-user', enabled: true, created_at_unix_seconds: 1_700_000_000, updated_at_unix_seconds: 1_700_000_000 },
        { user_id: '5'.repeat(32), network_id: networkId, name: 'disabled-user', enabled: false, created_at_unix_seconds: 1_700_000_000, updated_at_unix_seconds: 1_700_000_100 },
      ],
      visible: 'active-user', hidden: 'disabled-user', filter: 'Enabled only',
    },
    {
      page: 'routes', path: '/routes', permission: 'route.read', inventoryPath: '/routes?', responseKey: 'routes',
      records: [
        { route_id: '4'.repeat(32), network_id: networkId, node_id: '6'.repeat(32), prefix: '10.10.0.0/16', kind: 'subnet', mode: 'nat', metric: 100, state: 'approved', created_at_unix_seconds: 1_700_000_000 },
        { route_id: '5'.repeat(32), network_id: networkId, node_id: '6'.repeat(32), prefix: '10.20.0.0/16', kind: 'subnet', mode: 'nat', metric: 100, state: 'withdrawn', created_at_unix_seconds: 1_700_000_000 },
      ],
      visible: '10.10.0.0/16', hidden: '10.20.0.0/16', filter: 'Current only',
    },
    {
      page: 'access rules', path: '/access', permission: 'acl.read', inventoryPath: '/acl-rules?', responseKey: 'acl_rules',
      records: [
        { rule_id: '4'.repeat(32), network_id: networkId, priority: 10, action: 'accept', selector: {}, description: 'Enabled policy', enabled: true, configuration_epoch: 1 },
        { rule_id: '5'.repeat(32), network_id: networkId, priority: 20, action: 'deny', selector: {}, description: 'Disabled policy', enabled: false, configuration_epoch: 1 },
      ],
      visible: 'Enabled policy', hidden: 'Disabled policy', filter: 'Enabled only',
    },
    {
      page: 'relays', path: '/infrastructure', permission: 'relay.read', inventoryPath: '/relays?', responseKey: 'relays',
      records: [
        { relay_id: '4'.repeat(32), network_id: networkId, service_id: '6'.repeat(32), name: 'enabled-relay', endpoint: 'relay-one.example.test:443', enabled: true, created_at_unix_seconds: 1_700_000_000, configuration_epoch: 1 },
        { relay_id: '5'.repeat(32), network_id: networkId, service_id: '7'.repeat(32), name: 'disabled-relay', endpoint: 'relay-two.example.test:443', enabled: false, created_at_unix_seconds: 1_700_000_000, configuration_epoch: 1 },
      ],
      visible: 'enabled-relay', hidden: 'disabled-relay', filter: 'Enabled relays only',
    },
    {
      page: 'certificates', path: '/security', permission: 'certificate.read', inventoryPath: '/certificates?', responseKey: 'certificates',
      records: [
        { certificate_id: '4'.repeat(32), network_id: networkId, node_id: '6'.repeat(32), serial: 'ab01ab01', not_before_unix_seconds: 1_700_000_000, not_after_unix_seconds: 4_000_000_000, created_at_unix_seconds: 1_700_000_000 },
        { certificate_id: '5'.repeat(32), network_id: networkId, node_id: '7'.repeat(32), serial: 'cd02cd02', not_before_unix_seconds: 1_600_000_000, not_after_unix_seconds: 1_700_000_000, created_at_unix_seconds: 1_600_000_000 },
      ],
      visible: 'ab01ab01', hidden: 'cd02cd02', filter: 'Valid only',
    },
  ])('shows current $page by default and reveals inactive records on request', async ({ page: pageName, path: initialPath, permission, inventoryPath, responseKey, records, visible, hidden, filter }) => {
    vi.stubEnv('MODE', 'live')
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', permission])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes(inventoryPath)) return Promise.resolve(managementResponse(inventoryPath === '/access-subjects' ? { users: records, teams: [], memberships: [], grants: [], services: [], resources: [], resource_grants: [] } : { [responseKey]: records }))
      if (path.includes('/acl-rules?')) return Promise.resolve(managementResponse({ acl_rules: [] }))
      if (path.includes('/access-subjects')) return Promise.resolve(managementResponse({ users: [], teams: [], memberships: [], grants: [], services: [], resources: [], resource_grants: [] }))
      throw new Error(`Unexpected request ${path}`)
    }))

    renderPath(initialPath)
    if (pageName === 'certificates') {
      fireEvent.click(await screen.findByText('Device certificate'))
    }
    expect(await screen.findByText(visible)).toBeVisible()
    expect(screen.queryByText(hidden)).not.toBeInTheDocument()
    expect(screen.getByLabelText('Record visibility')).toHaveValue('current')
    expect(screen.getByRole('option', { name: filter })).toBeInTheDocument()
    if (pageName === 'nodes') {
      expect(screen.getByText('1 of 1 shown')).toBeVisible()
      expect(screen.getByRole('link', { name: 'List' })).toHaveTextContent('1')
    }

    fireEvent.change(screen.getByLabelText('Record visibility'), { target: { value: 'all' } })
    if (pageName === 'certificates') fireEvent.click(screen.getAllByText('Device certificate')[1])
    expect(await screen.findByText(hidden)).toBeVisible()
    if (pageName === 'nodes') {
      expect(screen.getByText('2 of 2 shown')).toBeVisible()
      expect(screen.getByText('Lease expired')).toBeVisible()
      expect(screen.getByRole('heading', { name: 'History' })).toBeVisible()
      expect(screen.getByText('1 inactive')).toBeVisible()
      expect(within(screen.getByRole('region', { name: 'History' })).getByRole('link', { name: /^View / })).toHaveAttribute('href', `/nodes/${'5'.repeat(32)}`)
      expect(screen.queryByText('Ephemeral enrollment')).not.toBeInTheDocument()
      expect(screen.getByRole('link', { name: 'List' })).toHaveTextContent('1')
    }
  })

  it('shows an administrator-assigned route as approved without sending it through approval', async () => {
    vi.stubEnv('MODE', 'live')
    const nodeId = '4'.repeat(32)
    const routeId = '5'.repeat(32)
    const route = { route_id: routeId, network_id: networkId, node_id: nodeId, prefix: '10.20.0.0/24', kind: 'subnet', mode: 'nat', metric: 100, state: 'approved', created_at_unix_seconds: 1_700_000_000, approved_at_unix_seconds: 1_700_000_000 }
    let assigned = false
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'node.read', 'route.read', 'route.manage'])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes('/nodes?')) return Promise.resolve(managementResponse({ nodes: [{ node_id: nodeId, network_id: networkId, name: 'Forwarding node', enabled_capabilities: 16, created_at_unix_seconds: 1_700_000_000, enrollment_class: 'durable' }] }))
      if (path.includes('/routes?')) return Promise.resolve(managementResponse({ routes: assigned ? [route] : [] }))
      if (path.endsWith('/routes/assign?expected_configuration_epoch=1')) {
        expect(init?.method).toBe('POST')
        assigned = true
        return Promise.resolve(managementResponse(route))
      }
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderPath('/routes/new')
    fireEvent.change(await screen.findByLabelText('Destination prefix'), { target: { value: route.prefix } })
    expect(screen.getByLabelText('Route through')).toHaveValue('')
    fireEvent.change(screen.getByLabelText('Route through'), { target: { value: nodeId } })
    fireEvent.click(screen.getByRole('button', { name: 'Add route' }))

    expect(await screen.findByRole('heading', { name: route.prefix })).toBeVisible()
    expect(screen.getByText('Approved')).toBeVisible()
    expect(screen.queryByRole('heading', { name: 'Approve route' })).not.toBeInTheDocument()
    expect(fetchMock.mock.calls.some(([input]) => String(input).endsWith(`/routes/${routeId}/approve`))).toBe(false)
  })

  it('creates a traffic rule from guided fields without exposing selector JSON', async () => {
    vi.stubEnv('MODE', 'live')
    const ruleId = '6'.repeat(32)
    let created = false
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'acl.read', 'acl.manage'])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes('/acl-rules?limit=')) return Promise.resolve(managementResponse({ acl_rules: created ? [{ rule_id: ruleId, network_id: networkId, priority: 100, action: 'accept', selector: { destination_prefixes: [{ address: 'ChgAAA==', prefix_length: 16 }], ip_protocol: 'IP_PROTOCOL_TCP', destination_ports: [{ first: 443, last: 443 }] }, description: 'Allow production HTTPS', enabled: true, configuration_epoch: 2 }] : [] }))
      if (path.includes('/access-subjects')) return Promise.resolve(managementResponse({ users: [], teams: [], memberships: [], grants: [], services: [], resources: [], resource_grants: [] }))
      if (path.endsWith(`/networks/${networkId}/acl-rules?expected_configuration_epoch=1`)) {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>
        expect(body).toMatchObject({ description: 'Allow production HTTPS', action: 'accept', priority: 100, selector: { destination_prefixes: [{ address: 'ChgAAA==', prefix_length: 16 }], ip_protocol: 'IP_PROTOCOL_TCP', destination_ports: [{ first: 80, last: 80 }, { first: 443, last: 443 }, { first: 8443, last: 8450 }] } })
        created = true
        return Promise.resolve(managementResponse({ rule_id: ruleId }))
      }
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderPath('/access/new')
    expect(await screen.findByRole('heading', { name: 'Add traffic rule' })).toBeVisible()
    expect(screen.queryByLabelText('Selector JSON')).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Rule name'), { target: { value: 'Allow production HTTPS' } })
    fireEvent.change(screen.getByLabelText('IPv4 prefix'), { target: { value: '10.24.0.0/16' } })
    expect(screen.getByLabelText('Port format help')).toBeVisible()
    fireEvent.change(screen.getByLabelText('Destination ports'), { target: { value: '80, 443, 8443-8450' } })
    fireEvent.click(screen.getByRole('checkbox', { name: /Confirm allowed traffic/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Create rule' }))

    expect(await screen.findByRole('heading', { name: 'Allow production HTTPS' })).toBeVisible()
    expect(screen.getByText('TCP · 443')).toBeVisible()
  })

  it('creates a port-scoped service and shows the saved controller record', async () => {
    vi.stubEnv('MODE', 'live')
    const service = { service_id: '4'.repeat(32), network_id: networkId, name: 'Web portal', protocol: 'tcp', ports: [{ first: 443, last: 443 }, { first: 8080, last: 8082 }], enabled: true, created_at_unix_seconds: 10, updated_at_unix_seconds: 10 }
    let created = false
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return response(session(['network.list', 'acl.read', 'acl.manage'], { role: 'operator' }))
      if (path.includes('/networks?')) return managementResponse({ networks: [{ network_id: networkId, name: 'Home', ipv4_pool: '100.64.0.0/24', configuration_epoch: created ? 2 : 1, created_at_unix_seconds: 10 }] })
      if (path.includes('/access-subjects')) return managementResponse({ users: [], teams: [], memberships: [], grants: [], resources: [], services: created ? [service] : [], resource_grants: [] })
      if (path.includes('/acl-rules?')) return managementResponse({ acl_rules: [] })
      if (path.endsWith(`/networks/${networkId}/services?expected_configuration_epoch=1`) && init?.method === 'POST') {
        expect(JSON.parse(String(init.body))).toEqual({ name: service.name, protocol: 'tcp', ports: service.ports })
        created = true
        return managementResponse(service)
      }
      throw new Error(`Unexpected request ${path}`)
    }))
    renderPath('/access/catalog')
    fireEvent.click(await screen.findByRole('button', { name: 'Add resource or service' }))
    fireEvent.change(screen.getByLabelText('Type'), { target: { value: 'service' } })
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Web portal' } })
    fireEvent.change(screen.getByLabelText('Ports'), { target: { value: '443, 8080-8082' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create service' }))
    expect(await screen.findByText('TCP 443, 8080-8082')).toBeVisible()
    expect(screen.getByText('Web portal')).toBeVisible()
  })

  it('previews a policy change without writing it or claiming service reachability', async () => {
    vi.stubEnv('MODE', 'live')
    const node = '4'.repeat(32)
    const rule = '5'.repeat(32)
    const writes: string[] = []
    const current = { configuration_epoch: 3, action: 'accept', default_result: false, destination_node_id: node, destination_ip: '10.2.0.1', matched_rule_id: rule, trace: [{ rule_id: rule, priority: 10, matched: true, action: 'accept' }] }
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return response(session(['network.list', 'node.read', 'acl.read']))
      if (path.includes('/networks?')) return managementResponse({ networks: [{ network_id: networkId, name: 'Home', ipv4_pool: '100.64.0.0/24', configuration_epoch: 3, created_at_unix_seconds: 10 }] })
      if (path.includes('/nodes?')) return managementResponse({ nodes: [{ node_id: node, name: 'Laptop', network_id: networkId, enrollment_class: 'remembered', enabled_capabilities: 0, created_at_unix_seconds: 10 }] })
      if (path.includes('/access-subjects')) return managementResponse({ users: [], teams: [], memberships: [], grants: [], resources: [], services: [], resource_grants: [] })
      if (path.includes('/acl-rules?')) return managementResponse({ acl_rules: [{ network_id: networkId, rule_id: rule, priority: 10, action: 'accept', selector: { ip_protocol: 'IP_PROTOCOL_TCP' }, description: 'Web access', enabled: true, configuration_epoch: 3 }] })
      if (init?.method === 'POST') writes.push(path)
      if (path.endsWith('/diagnostics')) return managementResponse({ policy: current, reachability: 'unknown', checked_at_unix_seconds: 30, findings: [] })
      if (path.endsWith('/policy-preview')) {
        expect(JSON.parse(String(init?.body))).toMatchObject({ flow: { source_node_id: node, destination_ip: '10.2.0.1', destination_port: 443 }, proposed_rules: [{ rule_id: rule, enabled: false, selector: { ip_protocol: 'IP_PROTOCOL_TCP' } }] })
        return managementResponse({ scope: 'manual_acl_with_current_managed_access', current, proposed: { ...current, action: 'deny', default_result: true, trace: [], matched_rule_id: undefined } })
      }
      throw new Error(`Unexpected request ${path}`)
    }))
    renderPath('/access')
    fireEvent.click(await screen.findByRole('link', { name: 'Check access' }))
    expect(await screen.findByText('Check a private connection')).toBeVisible()
    fireEvent.change(screen.getByLabelText('Source device'), { target: { value: node } })
    fireEvent.change(screen.getByLabelText('Destination IP'), { target: { value: '10.2.0.1' } })
    fireEvent.change(screen.getByLabelText('Preview a change'), { target: { value: rule } })
    fireEvent.click(screen.getByRole('button', { name: 'Check access' }))
    expect(await screen.findByText(/Preview · Denied by policy/)).toBeVisible()
    expect(screen.getByText(/Reachability unverified/)).toBeVisible()
    expect(writes.map(path => path.split('/').at(-1))).toEqual(['diagnostics', 'policy-preview'])
  })

  it('loads the owner global audit stream once and renders recovery actors without selecting a network', async () => {
    vi.stubEnv('MODE', 'live')
    const secondNetworkId = '5'.repeat(32)
    const recoveryId = '6'.repeat(32)
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'network.read', 'audit.read_global'], { username: 'owner', role: 'owner', all_networks: true, network_ids: [] })))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [
        { network_id: networkId, name: 'First network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 },
        { network_id: secondNetworkId, name: 'Second network', ipv4_pool: '100.65.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 },
      ] }))
      if (path.endsWith('/v1/admin/audit/page?limit=250')) return Promise.resolve(managementResponse({ next_cursor: 'older', events: [{ event_id: '7'.repeat(32), actor_kind: 'recovery_grant', actor_id: recoveryId, action: 'administrator.recover', target_type: 'administrator_session', details: {}, created_at_unix_seconds: 1_700_000_100 }] }))
      if (path.endsWith('/v1/admin/audit/page?limit=250&cursor=older')) return Promise.resolve(managementResponse({ events: [{ event_id: '8'.repeat(32), actor_kind: 'system', action: 'route.withdraw', target_type: 'route', details: {}, created_at_unix_seconds: 1_700_000_000 }] }))
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    renderPath('/audit')
    expect(await screen.findByText(`Recovery grant · ${recoveryId.slice(0, 8)}…${recoveryId.slice(-4)}`)).toBeVisible()
    expect(screen.getByText(recoveryId)).toBeVisible()
    expect(screen.getAllByText('Global')[0]).toBeVisible()
    expect(screen.queryByLabelText('Selected network')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Older events' }))
    expect(await screen.findByText('8'.repeat(32))).toBeVisible()
    expect(screen.getByRole('button', { name: 'Older events' })).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: 'Newer events' }))
    expect(await screen.findByText(recoveryId)).toBeVisible()
    const paths = fetchMock.mock.calls.map(([input]) => String(input))
    expect(paths.filter((path) => path.endsWith('/v1/admin/audit/page?limit=250'))).toHaveLength(1)
    expect(paths.some((path) => /\/networks\/[0-9a-f]{32}\/audit/.test(path))).toBe(false)
  })

  it.each([
    { path: '/nodes/new', field: 'Server or connector name', command: /sudo laneway node install .* --token-file \.\/laneway\.code/, userId: '' },
    { path: `/users/${'4'.repeat(32)}/enroll`, field: 'Device name', command: /laneway connect .* --ephemeral --token-file \.\/laneway\.code/, userId: '4'.repeat(32) },
  ])('renders the canonical one-time enrollment command for $path', async ({ path: initialPath, field, command, userId }) => {
    vi.stubEnv('MODE', 'live')
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'enrollment.issue', ...(userId ? ['acl.read'] : [])])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes('/acl-rules?')) return Promise.resolve(managementResponse({ acl_rules: [] }))
      if (path.includes('/access-subjects')) return Promise.resolve(managementResponse({ users: userId ? [{ user_id: userId, network_id: networkId, name: 'Example User', enabled: true, created_at_unix_seconds: 1_700_000_000, updated_at_unix_seconds: 1_700_000_000 }] : [], teams: [], memberships: [], grants: [], services: [], resources: [], resource_grants: [] }))
      if (path.endsWith('/enrollment-tokens')) return Promise.resolve(managementResponse({ enrollment_token: 'test-one-time-enrollment-secret' }))
      throw new Error(`Unexpected request ${path}`)
    }))

    renderPath(initialPath)
    fireEvent.change(await screen.findByLabelText(field), { target: { value: 'test enrollment' } })
    fireEvent.click(screen.getByRole('button', { name: 'Issue token' }))

    expect(await screen.findByRole('heading', { name: 'Invitation for test enrollment' })).toBeVisible()
    if (userId) {
      expect(screen.getByText(/^laneway connect .* --ephemeral$/)).toBeVisible()
      fireEvent.click(screen.getByText('Use a token file instead'))
    }
    expect(screen.getByText(command)).toBeVisible()
  })

  it.each([true, false])('shows only the owner’s grants and respects device edit permissions (manage=%s)', async manage => {
    vi.stubEnv('MODE', 'live')
    const node = '4'.repeat(32)
    const owner = '5'.repeat(32)
    const team = '6'.repeat(32)
    const grant = '7'.repeat(32)
    const base = { network_id: networkId, created_at_unix_seconds: 10 }
    const permissions = ['network.list', 'node.read', 'acl.read', ...(manage ? ['acl.manage'] : [])]
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return response(session(permissions, { role: manage ? 'operator' : 'auditor' }))
      if (path.includes('/networks?')) return managementResponse({ networks: [{ ...base, name: 'Home', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1 }] })
      if (path.includes('/nodes?')) return managementResponse({ nodes: [{ ...base, node_id: node, name: 'Laptop', user_id: owner, enrollment_class: 'remembered', enabled_capabilities: 0 }] })
      if (path.includes('/node-locations?')) return managementResponse({ node_locations: [] })
      if (path.includes('/acl-rules?')) return managementResponse({ acl_rules: [] })
      if (path.includes('/access-subjects')) return managementResponse({
        users: [{ ...base, user_id: owner, name: 'Alex', enabled: true, updated_at_unix_seconds: 10 }],
        teams: [{ ...base, team_id: team, name: 'Support', updated_at_unix_seconds: 10 }],
        memberships: [{ ...base, team_id: team, user_id: owner }],
        grants: [
          { ...base, grant_id: grant, subject_kind: 'team', subject_id: team, target_kind: 'network' },
          { ...base, grant_id: '8'.repeat(32), subject_kind: 'user', subject_id: '9'.repeat(32), target_kind: 'node', node_id: node },
        ],
        resources: [], services: [], resource_grants: [],
        device_limits: [{ network_id: networkId, node_id: node, grant_ids: [grant] }],
      })
      throw new Error('Unexpected request')
    }))
    renderPath('/nodes/' + node)
    expect(await screen.findByText(/Team · Support/)).toBeVisible()
    expect(screen.queryByText('Device · Laptop')).not.toBeInTheDocument()
    const edit = screen.queryByRole('button', { name: 'Edit access' })
    if (!manage) {
      expect(edit).not.toBeInTheDocument()
      expect(screen.queryByRole('link', { name: /Add a grant/ })).not.toBeInTheDocument()
      return
    }
    expect(screen.getByRole('link', { name: 'Add a grant for Alex' })).toHaveAttribute('href', '/users/' + owner + '/grants/new?device=' + node)
    fireEvent.click(edit!)
    expect(screen.getAllByRole('checkbox')).toHaveLength(1)
    const save = screen.getByRole('button', { name: 'Save device access' })
    expect(save).toBeDisabled()
    fireEvent.click(screen.getByRole('checkbox', { name: /Support/ }))
    expect(save).toBeEnabled()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.getByText(/1 grant selected/)).toBeVisible()
  })

  it('binds Mac pairing to a remembered user and displays only the encrypted link', async () => {
    vi.stubEnv('MODE', 'live')
    const userId = '4'.repeat(32)
    const secret = 'one-time-private-token'
    const seal = vi.fn(async () => ({ kind: 'mac' as const, token: 'laneway://join/v1/sealed', fingerprint: 'A12BC34DE56F' }))
    const prepare = vi.spyOn(macInvitations, 'prepareMacInvitation').mockResolvedValue(seal)
    try {
      vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input)
        if (path.endsWith('/auth/session')) return response(session(['network.list', 'enrollment.issue', 'acl.read']))
        if (path.includes('/networks?')) return managementResponse({ networks: [{ network_id: networkId, name: 'Home', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] })
        if (path.includes('/acl-rules?')) return managementResponse({ acl_rules: [] })
        if (path.includes('/access-subjects')) return managementResponse({ users: [{ user_id: userId, network_id: networkId, name: 'Alex', enabled: true, created_at_unix_seconds: 1_700_000_000, updated_at_unix_seconds: 1_700_000_000 }], teams: [], memberships: [], grants: [], services: [], resources: [], resource_grants: [] })
        if (path.endsWith('/enrollment-tokens')) {
          const body = JSON.parse(String(init?.body))
          expect(body).toMatchObject({ network_id: networkId, user_id: userId, enrollment_class: 'remembered', session_lifetime_seconds: 0 })
          expect(body.enabled_capabilities).toBeUndefined()
          return managementResponse({ ...body, enrollment_token: secret })
        }
        throw new Error('Unexpected request')
      }))
      renderPath(`/users/${userId}/enroll`)
      fireEvent.change(await screen.findByLabelText('Device name'), { target: { value: 'Laptop' } })
      fireEvent.change(screen.getByLabelText('Enrollment'), { target: { value: 'mac' } })
      fireEvent.change(screen.getByLabelText('Mac pairing code'), { target: { value: 'mac1.test' } })
      fireEvent.change(screen.getByLabelText('Check code'), { target: { value: '123456789ABC' } })
      fireEvent.click(screen.getByRole('button', { name: 'Create Mac invitation' }))
      expect(await screen.findByText('laneway://join/v1/sealed')).toBeVisible()
      expect(prepare).toHaveBeenCalledWith('mac1.test', '123456789ABC', networkId, window.location.origin)
      expect(seal).toHaveBeenCalledWith(secret, expect.any(Number))
      expect(document.body.textContent).not.toContain(secret)
      expect(screen.queryByText('Command')).not.toBeInTheDocument()
    } finally { prepare.mockRestore() }
  })

  it('reports configured inventory without presenting relay enablement as runtime health', async () => {
    vi.stubEnv('MODE', 'live')
    const nodeId = '4'.repeat(32)
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'node.read', 'route.read', 'acl.read', 'relay.read', 'certificate.read'])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes('/nodes?')) return Promise.resolve(managementResponse({ nodes: [{ node_id: nodeId, network_id: networkId, name: 'configured-node', enabled_capabilities: 0, created_at_unix_seconds: 1_700_000_000, enrollment_class: 'durable' }] }))
      if (path.includes('/routes?')) return Promise.resolve(managementResponse({ routes: [{ route_id: '5'.repeat(32), network_id: networkId, node_id: nodeId, prefix: '10.20.0.0/16', kind: 'subnet', mode: 'nat', metric: 100, state: 'approved', created_at_unix_seconds: 1_700_000_000 }] }))
      if (path.includes('/access-subjects')) return Promise.resolve(managementResponse({ users: [], teams: [], memberships: [], grants: [], services: [], resources: [], resource_grants: [] }))
      if (path.includes('/acl-rules?')) return Promise.resolve(managementResponse({ acl_rules: [{ rule_id: '6'.repeat(32), network_id: networkId, priority: 100, action: 'accept', selector: {}, description: 'Configured rule', enabled: true, configuration_epoch: 1 }] }))
      if (path.includes('/relays?')) return Promise.resolve(managementResponse({ relays: [{ relay_id: '7'.repeat(32), network_id: networkId, service_id: '8'.repeat(32), name: 'enabled-relay', endpoint: 'relay.example.test:443', enabled: true, created_at_unix_seconds: 1_700_000_000, configuration_epoch: 1 }] }))
      if (path.includes('/certificates?')) return Promise.resolve(managementResponse({ certificates: [] }))
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderPath('/overview')
    expect(await screen.findByText('configured-node')).toBeVisible()
    expect(screen.getByText('Device status unavailable')).toBeVisible()
    expect(screen.queryByText('Connected')).not.toBeInTheDocument()
    expect(screen.queryByText('Online')).not.toBeInTheDocument()
    expect(screen.queryByText('active nodes and relays')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('link', { name: 'Settings' }))
    fireEvent.click(await screen.findByRole('link', { name: /^Network and relays/ }))
    expect(await screen.findByRole('heading', { name: 'Network and relays' })).toBeVisible()
    expect(screen.getByText('Enabled relays')).toBeVisible()
    expect(screen.getByText('Runtime status')).toBeVisible()
    expect(screen.getByText('Not reported')).toBeVisible()
    expect(screen.getByText('No relay health telemetry')).toBeVisible()
    expect(screen.getByText('Configured')).toBeVisible()
    expect(screen.queryByText('Relays online')).not.toBeInTheDocument()
    expect(screen.queryByText('Coverage')).not.toBeInTheDocument()
  })

  it('marks permission-limited inventory counts as unavailable instead of zero', async () => {
    vi.stubEnv('MODE', 'live')
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list'])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [{ network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 }] }))
      throw new Error(`Unexpected request ${path}`)
    }))

    renderPath('/overview')
    expect(await screen.findByText('Scoped network')).toBeVisible()
    expect(screen.getByRole('heading', { name: 'Overview' })).toBeVisible()
    expect(screen.queryByRole('link', { name: 'Devices' })).not.toBeInTheDocument()
    expect(screen.queryByText(/devices online/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('link', { name: 'Settings' }))
    fireEvent.click(await screen.findByRole('link', { name: /^Network and relays/ }))
    expect(await screen.findByText('Relay inventory unavailable')).toBeVisible()
    expect(screen.getByText('This administrator cannot read relay records.')).toBeVisible()
    const infrastructureSummary = screen.getByLabelText('Infrastructure summary')
    expect(within(infrastructureSummary).getByText('Not authorized')).toBeVisible()
  })

  it('shows node details without offering unsupported network actions', async () => {
    vi.stubEnv('MODE', 'live')
    const secondNetworkId = '5'.repeat(32)
    const nodeId = '4'.repeat(32)
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['network.list', 'node.read', 'route.read'], { network_ids: [networkId, secondNetworkId] })))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [
        { network_id: networkId, name: 'First network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 },
        { network_id: secondNetworkId, name: 'Second network', ipv4_pool: '100.65.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 },
      ] }))
      if (path.includes(`/networks/${networkId}/nodes?`)) return Promise.resolve(managementResponse({ nodes: [{ node_id: nodeId, network_id: networkId, name: 'office-node', enabled_capabilities: 0, created_at_unix_seconds: 1_700_000_000, enrollment_class: 'durable' }] }))
      if (path.includes(`/networks/${secondNetworkId}/nodes?`)) return Promise.resolve(managementResponse({ nodes: [] }))
      if (path.includes('/routes?')) return Promise.resolve(managementResponse({ routes: [] }))
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderPath('/networks?view=nodes')
    expect(await screen.findByText('office-node')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Move' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Connectivity' })).not.toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'Unassigned' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('link', { name: /^View / }))
    expect(await screen.findByRole('heading', { name: 'Device details' })).toBeVisible()

    const paths = fetchMock.mock.calls.map(([input]) => String(input))
    expect(paths.some((path) => path.includes('/network-connections'))).toBe(false)
    expect(paths.some((path) => path.includes(`/nodes/${nodeId}/move`))).toBe(false)
  })

  it('limits application consent to the scopes the administrator chooses and may grant', async () => {
    vi.stubEnv('MODE', 'live')
    const requestId = '4'.repeat(32)
    let approval: { scopes?: string[] } | undefined
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session([
        'network.list', 'network.read', 'node.read', 'application_installation.manage',
      ])))
      if (path.includes('/networks?')) return Promise.resolve(managementResponse({ networks: [
        { network_id: networkId, name: 'Scoped network', ipv4_pool: '100.64.0.0/24', configuration_epoch: 1, created_at_unix_seconds: 1_700_000_000 },
      ] }))
      if (path.includes('/nodes?')) return Promise.resolve(managementResponse({ nodes: [] }))
      if (path.endsWith(`/oauth/authorization-requests/${requestId}`)) return Promise.resolve(response({
        request_id: requestId,
        application: {
          application_id: '5'.repeat(32), client_id: `lnw_client_v1.${'5'.repeat(32)}`,
          name: 'Example integration', homepage_uri: 'https://app.example.test', setup_uri: 'https://app.example.test/setup',
          redirect_uris: ['https://app.example.test/callback'], scopes: ['network.read', 'node.read', 'route.manage'],
          token_endpoint_auth_method: 'client_secret_basic', enabled: true,
          created_at_unix_seconds: 1_700_000_000, updated_at_unix_seconds: 1_700_000_000,
        },
        redirect_uri: 'https://app.example.test/callback',
        scopes: ['network.read', 'node.read', 'route.manage'],
        expires_at_unix_seconds: 4_000_000_000,
      }))
      if (path.endsWith(`/application-authorization-requests/${requestId}/approve`)) {
        approval = JSON.parse(String(init?.body)) as { scopes?: string[] }
        return new Promise<Response>(() => {})
      }
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderPath(`/applications/install?request=${requestId}`)
    expect(await screen.findByRole('heading', { name: 'Connect Example integration' })).toBeVisible()
    await waitFor(() => expect(screen.getByRole('checkbox', { name: 'Manage routes' })).toBeDisabled())
    await waitFor(() => expect(screen.getByRole('checkbox', { name: 'View nodes' })).toBeChecked())
    fireEvent.click(screen.getByRole('checkbox', { name: 'View nodes' }))
    fireEvent.click(screen.getByRole('button', { name: 'Allow access' }))

    await waitFor(() => expect(approval).toEqual({ scopes: ['network.read'] }))
  })

  it('shows registration permissions and callback URLs in one review', async () => {
    vi.stubEnv('MODE', 'live')
    const requestId = '6'.repeat(32)
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['application.manage'])))
      if (path.endsWith(`/application-registration-requests/${requestId}`)) return Promise.resolve(managementResponse({
        request_id: requestId,
        manifest: {
          name: 'Dispatch', homepage_uri: 'https://dispatch.example.test', setup_uri: 'https://dispatch.example.test/setup',
          redirect_uris: ['https://dispatch.example.test/oauth/callback', 'https://dispatch.example.test/oauth/device'],
          scopes: ['network.read', 'node.read'], token_endpoint_auth_method: 'client_secret_basic',
        },
        expires_at_unix_seconds: 4_000_000_000,
      }))
      throw new Error(`Unexpected request ${path}`)
    }))

    renderPath(`/applications/consent?request=${requestId}`)
    expect(await screen.findByRole('heading', { name: 'Register Dispatch?' })).toBeVisible()
    expect(screen.getByRole('heading', { name: 'Permissions it can request' })).toBeVisible()
    expect(screen.getByTitle('https://dispatch.example.test/setup')).toHaveTextContent('https://dispatch.example.test/setup')
    expect(screen.getByTitle('https://dispatch.example.test/oauth/callback')).toHaveTextContent('https://dispatch.example.test/oauth/callback')
    expect(screen.getByTitle('https://dispatch.example.test/oauth/device')).toHaveTextContent('https://dispatch.example.test/oauth/device')
    expect(screen.getByText('Registration does not give Dispatch network access. You choose a network and approve its permissions when you connect it.')).toBeVisible()
    expect(screen.queryByText('Maximum access')).not.toBeInTheDocument()
  })

  it('deletes a disabled registered application', async () => {
    vi.stubEnv('MODE', 'live')
    const applicationId = '7'.repeat(32)
    let deleted = false
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/auth/session')) return Promise.resolve(response(session(['application.read', 'application.manage'])))
      if (path.includes('/applications?')) return Promise.resolve(managementResponse({ applications: deleted ? [] : [{
        application_id: applicationId, client_id: `lnw_client_v1.${applicationId}`, name: 'Dispatch',
        homepage_uri: 'https://dispatch.example.test', setup_uri: 'https://dispatch.example.test/setup',
        redirect_uris: ['https://dispatch.example.test/oauth/callback'], scopes: ['network.read'],
        token_endpoint_auth_method: 'client_secret_basic', enabled: false,
        created_at_unix_seconds: 1_700_000_000, updated_at_unix_seconds: 1_700_000_100,
      }] }))
      if (path.endsWith(`/applications/${applicationId}`) && init?.method === 'DELETE') {
        deleted = true
        const now = Math.floor(Date.now() / 1000)
        return Promise.resolve(new Response(null, { status: 204, headers: {
          'X-Laneway-Session-ID': '2'.repeat(32),
          'X-Laneway-Session-Idle-Expires-At': String(now + 1800),
          'X-Laneway-Session-Absolute-Expires-At': String(now + 3600),
        } }))
      }
      throw new Error(`Unexpected request ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    vi.stubGlobal('confirm', vi.fn(() => true))

    renderPath('/applications')
    expect(await screen.findByText('Dispatch')).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(screen.queryByText('Dispatch')).not.toBeInTheDocument())
    expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining(`/applications/${applicationId}`), expect.objectContaining({ method: 'DELETE' }))
  })
})
