import { expect, test, type Page } from '@playwright/test'

const expectedMode = process.env.LANEWAY_EXPECTED_BUILD_MODE
const password = 'compiled live password'
const principalId = '1'.repeat(32)
const sessionId = '2'.repeat(32)
const networkId = '3'.repeat(32)
const accessUserId = '6'.repeat(32)
const accessTeamId = '7'.repeat(32)
const csrfToken = 'c'.repeat(43)
const browserSessionCookieName = '__Host-laneway_admin_session'
const permissions = [
  'network.list', 'network.read', 'network.create', 'enrollment.issue', 'bootstrap_bundle.create',
  'node.read', 'node.manage', 'route.read', 'route.manage', 'acl.read', 'acl.manage', 'relay.read',
  'relay.manage', 'certificate.read', 'certificate.revoke', 'audit.read', 'audit.read_global', 'principal.manage',
  'session.manage_others', 'recovery.manage', 'root_token.rotate', 'integration.manage',
]

type Network = {
  network_id: string
  name: string
  ipv4_pool: string
  configuration_epoch: number
  created_at_unix_seconds: number
}

const controllerNetwork: Network = {
  network_id: networkId,
  name: 'Controller inventory canary',
  ipv4_pool: '100.90.0.0/24',
  configuration_epoch: 17,
  created_at_unix_seconds: 1_700_000_000,
}

function sessionView(activeSessionId = sessionId, username = 'console-owner') {
  const now = Math.floor(Date.now() / 1000)
  return {
    principal_id: principalId,
    username,
    role: 'owner',
    permissions,
    all_networks: true,
    network_ids: [],
    session_id: activeSessionId,
    idle_lifetime_seconds: 1800,
    idle_expires_at_unix_seconds: now + 1800,
    absolute_expires_at_unix_seconds: now + 28_800,
    csrf_token: csrfToken,
  }
}

function sessionHeaders(activeSessionId = sessionId) {
  const now = Math.floor(Date.now() / 1000)
  return {
    'X-Laneway-Session-ID': activeSessionId,
    'X-Laneway-Session-Idle-Expires-At': String(now + 1800),
    'X-Laneway-Session-Absolute-Expires-At': String(now + 28_800),
  }
}

function requestCookieValue(cookieHeader: string | undefined, name: string) {
  return cookieHeader?.split(';').map((value) => value.trim()).find((value) => value.startsWith(`${name}=`))?.slice(name.length + 1)
}

function browserSessionSetCookie(value: string) {
  return `${browserSessionCookieName}=${value}; Path=/; Secure; HttpOnly; SameSite=Strict`
}

async function mockManagementApi(page: Page, networks: Network[], auditEvents: unknown[] = [], nodeOverrides: Record<string, unknown> = {}) {
  const requests: Array<{ authorization?: string; csrf?: string; method: string; origin: string; path: string }> = []
  await page.route('**/v1/admin/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const headers = request.headers()
    requests.push({ authorization: headers.authorization, csrf: headers['x-laneway-csrf'], method: request.method(), origin: url.origin, path: `${url.pathname}${url.search}` })

    if (url.pathname === '/v1/admin/auth/session') return route.fulfill({ status: 401, json: { error: 'unauthorized' } })
    if (url.pathname === '/v1/admin/auth/state') return route.fulfill({ json: { state: 'sign_in' } })
    if (url.pathname === '/v1/admin/auth/login') {
      const body = request.postDataJSON() as { username?: string; password?: string }
      return body.username === 'console-owner' && body.password === password
        ? route.fulfill({ json: sessionView() })
        : route.fulfill({ status: 401, json: { error: 'unauthorized' } })
    }
    if (url.pathname === '/v1/admin/networks') return route.fulfill({ headers: sessionHeaders(), json: { networks } })
    if (url.pathname === '/v1/admin/audit/page') return route.fulfill({ headers: sessionHeaders(), json: { events: auditEvents } })

    const prefix = `/v1/admin/networks/${networkId}`
    const responses: Record<string, unknown> = {
      [`${prefix}/nodes`]: { nodes: [{ node_id: '4'.repeat(32), network_id: networkId, user_id: accessUserId, name: 'controller-node-canary', enabled_capabilities: 16, ipv4_address: '100.90.0.9', created_at_unix_seconds: 1_700_000_100, enrollment_class: 'durable', ...nodeOverrides }] },
      [`${prefix}/routes`]: { routes: [{ route_id: '5'.repeat(32), network_id: networkId, node_id: '4'.repeat(32), prefix: '0.0.0.0/0', kind: 'exit', mode: 'nat', metric: 100, state: 'approved', created_at_unix_seconds: 1_700_000_100 }] },
      [`${prefix}/acl-rules`]: { acl_rules: [] },
      [`${prefix}/access-subjects`]: {
        users: [{ user_id: accessUserId, network_id: networkId, name: 'Private operator', enabled: true, created_at_unix_seconds: 1_700_000_100, updated_at_unix_seconds: 1_700_000_100 }],
        teams: [{ team_id: accessTeamId, network_id: networkId, name: 'Operations Team', created_at_unix_seconds: 1_700_000_100, updated_at_unix_seconds: 1_700_000_100 }],
        memberships: [{ network_id: networkId, team_id: accessTeamId, user_id: accessUserId, created_at_unix_seconds: 1_700_000_100 }],
        grants: [], resources: [], services: [], resource_grants: [],
      },
      [`${prefix}/relays`]: { relays: [] },
      [`${prefix}/certificates`]: { certificates: [] },
      [`${prefix}/audit/page`]: { events: [] },
    }
    const response = responses[url.pathname]
    return response === undefined
      ? route.fulfill({ status: 404, json: { error: 'unexpected management request' } })
      : route.fulfill({ headers: sessionHeaders(), json: response })
  })
  return requests
}

async function signIn(page: Page, enteredPassword = password) {
  await page.goto('/sign-in')
  await page.getByLabel('Username').fill('console-owner')
  await page.getByLabel('Password').fill(enteredPassword)
  await page.getByRole('button', { name: 'Sign in' }).click()
}

test('compiled artifact preserves its declared authentication boundary', async ({ page }) => {
  expect(['live', 'demo']).toContain(expectedMode)
  if (expectedMode === 'live') await mockManagementApi(page, [])
  await page.addInitScript(() => {
    window.localStorage.setItem('laneway-console-admin-token', 'legacy-secret')
    window.sessionStorage.setItem('laneway-console-operator', 'Legacy Name')
  })
  await page.goto('/sign-in')
  await expect(page.locator('link[rel="icon"]')).toHaveAttribute('href', '/laneway-mark.svg')
  await expect(page.locator('link[rel="apple-touch-icon"]')).toHaveAttribute('href', '/apple-touch-icon.png')
  await expect(page.locator('link[rel="manifest"]')).toHaveAttribute('href', '/site.webmanifest')
  await expect(page.locator('.brand-mark:visible')).toHaveAttribute('src', '/laneway-mark.svg')
  expect(await page.evaluate(() => [window.localStorage.getItem('laneway-console-admin-token'), window.sessionStorage.getItem('laneway-console-operator')])).toEqual([null, null])

  if (expectedMode === 'live') {
    await expect(page.getByRole('heading', { name: 'Sign in to Laneway' })).toBeVisible()
    await expect(page.getByLabel('Username')).toBeVisible()
    await expect(page.getByLabel('Password')).toBeVisible()
    await expect(page.getByLabel(/administrator token|controller address|operator label/i)).toHaveCount(0)
    await expect(page.getByRole('note', { name: 'Demo data notice' })).toHaveCount(0)
  } else {
    await expect(page).toHaveURL(/\/overview$/)
    await expect(page.getByRole('note', { name: 'Demo data notice' })).toBeVisible()
    await expect(page.getByLabel('Signed in administrator')).toHaveCount(0)
  }
})

test('compiled live artifact refuses an authentication redirect before sending credentials off origin', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  let redirectedRequestObserved = false
  await page.route('https://redirect.invalid/**', async (route) => {
    redirectedRequestObserved = true
    await route.fulfill({ json: sessionView() })
  })
  await page.route('**/v1/admin/**', async (route) => {
    const url = new URL(route.request().url())
    if (url.pathname === '/v1/admin/auth/session') return route.fulfill({ status: 401, json: { error: 'unauthorized' } })
    if (url.pathname === '/v1/admin/auth/state') return route.fulfill({ json: { state: 'sign_in' } })
    if (url.pathname === '/v1/admin/auth/login') {
      return route.fulfill({ status: 307, headers: { Location: 'https://redirect.invalid/collect' }, body: '' })
    }
    return route.fulfill({ status: 404, json: { error: 'unexpected management request' } })
  })

  await signIn(page)

  await expect(page.getByLabel('Password')).toHaveValue('')
  await expect(page.getByRole('alert').filter({ hasText: 'Failed to fetch' })).toBeVisible()
  await expect(page).toHaveURL(/\/sign-in$/)
  expect(redirectedRequestObserved).toBe(false)
})

test('compiled live artifact uses same-origin cookie transport and real permissioned inventory', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  const requests = await mockManagementApi(page, [controllerNetwork])

  await signIn(page, 'rejected password value')
  await expect(page.getByText('The username or password was rejected.')).toBeVisible()
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page).toHaveURL(/\/overview$/)
  await expect(page.getByText('Controller inventory canary', { exact: true })).toBeVisible()
  await expect(page.getByLabel('Signed in administrator')).toContainText('console-owner')
  await page.getByRole('link', { name: 'Devices', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Devices', level: 1 })).toBeVisible()
  const networkViews = page.getByRole('navigation', { name: 'Network workspace views' })
  await expect(networkViews.getByRole('link', { name: 'List' })).toHaveAttribute('aria-current', 'page')
  await expect(page.getByText('controller-node-canary', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('Network exit', { exact: true })).toBeVisible()
  await expect(networkViews.getByRole('link', { name: 'Connectivity' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  await page.getByRole('link', { name: /^Networks/ }).click()
  await page.getByRole('button', { name: 'Add Network' }).click()
  await expect(page.getByRole('heading', { name: 'Create Network' })).toBeVisible()
  await expect(page.getByLabel('IPv4 address pool')).toBeVisible()
  await page.getByRole('button', { name: 'Cancel' }).click()
  await page.getByRole('link', { name: 'People' }).click()
  await expect(page.getByRole('heading', { name: 'People' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Users' })).toHaveAttribute('aria-current', 'page')
  await expect(page.getByText('Private operator', { exact: true })).toBeVisible()
  await page.getByRole('link', { name: 'Teams' }).click()
  await expect(page.getByRole('heading', { name: 'People' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'People' })).toHaveAttribute('aria-current', 'page')
  await expect(page.getByRole('link', { name: 'Teams' })).toHaveAttribute('aria-current', 'page')
  await expect(page.getByText('Operations Team', { exact: true })).toBeVisible()

  expect(requests.length).toBeGreaterThan(0)
  expect(requests.every((request) => request.authorization === undefined)).toBe(true)
  expect(new Set(requests.map((request) => request.origin))).toEqual(new Set([new URL(page.url()).origin]))
  expect(requests.filter((request) => request.method === 'GET').every((request) => request.csrf === undefined)).toBe(true)
})

test('compiled live artifact keeps multiple Networks in one workspace', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  const requests = await mockManagementApi(page, [controllerNetwork, { ...controllerNetwork, network_id: '5'.repeat(32), name: 'Second controller canary' }])

  await signIn(page)
  await expect(page.getByLabel('Select network')).toBeVisible()
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  await page.getByRole('link', { name: /^Networks/ }).click()
  await expect(page.getByRole('heading', { name: '2 Networks' })).toBeVisible()

  await page.getByRole('link', { name: 'Devices', exact: true }).click()
  await expect(page.getByText('controller-node-canary', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('combobox', { name: 'Network', exact: true }).locator('option')).toHaveText([
    'All networks', 'Controller inventory canary', 'Second controller canary',
  ])
  await expect(page.getByRole('link', { name: /^View controller|^View ibmcloud/ })).toHaveCount(1)
  expect(requests.some((request) => request.path === '/v1/admin/audit/page?limit=250')).toBe(true)
  expect(requests.some((request) => request.path.includes(`/networks/${networkId}/audit`))).toBe(false)
  await expect(page.getByRole('note', { name: 'Demo data notice' })).toHaveCount(0)
})

test('compiled live audit keeps the event detail visible while the event stream scrolls', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  await page.setViewportSize({ width: 1440, height: 900 })
  const now = Math.floor(Date.now() / 1000)
  const events = Array.from({ length: 40 }, (_, index) => ({
    event_id: (index + 10).toString(16).padStart(32, '0'),
    network_id: networkId,
    actor_kind: 'system',
    action: 'node.update',
    target_type: 'node',
    target_id: '4'.repeat(32),
    details: { sequence: index + 1 },
    created_at_unix_seconds: now - index * 60,
  }))
  await mockManagementApi(page, [controllerNetwork], events)

  await signIn(page)
  await page.getByRole('link', { name: 'Activity', exact: true }).click()
  await expect(page.locator('.audit-day > button')).toHaveCount(events.length)
  const stream = page.locator('.audit-stream-scroll')
  const inspector = page.getByLabel('Selected audit event detail')
  await expect(stream).toBeVisible()
  await expect(inspector).toBeVisible()

  await stream.evaluate((element) => { element.scrollTop = element.scrollHeight })
  expect(await stream.evaluate((element) => element.scrollTop)).toBeGreaterThan(0)
  expect(await page.evaluate(() => window.scrollY)).toBe(0)
  const inspectorBox = await inspector.boundingBox()
  expect(inspectorBox).not.toBeNull()
  expect((inspectorBox?.y ?? 0) + (inspectorBox?.height ?? 0)).toBeLessThanOrEqual(900)

  await page.locator('.audit-day > button').last().click()
  await expect(inspector.getByText(events.at(-1)?.event_id ?? '', { exact: true })).toBeVisible()
  expect(await page.evaluate(() => window.scrollY)).toBe(0)
})

test('compiled live detail pages contain long names and identifiers at every layout width', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  const nodeId = '4'.repeat(32)
  const longName = `ibmcloud-shared-exit-v0261~expired-exit~${nodeId}`
  await mockManagementApi(page, [controllerNetwork], [], {
    name: longName,
    enrollment_class: 'ephemeral',
    lease_expires_at_unix_seconds: 1,
  })

  await signIn(page)
  await page.getByRole('link', { name: 'Devices', exact: true }).click()

  await page.getByLabel('Record visibility').selectOption('all')

  const compactName = page.locator('.node-history__row .entity-title strong')
  await expect(compactName).toHaveText(longName)
  await expect(compactName).toHaveAttribute('title', longName)
  expect(await compactName.evaluate((element) => ({
    overflow: getComputedStyle(element).overflow,
    textOverflow: getComputedStyle(element).textOverflow,
    whiteSpace: getComputedStyle(element).whiteSpace,
  }))).toEqual({ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' })

  await page.getByRole('link', { name: /^View controller|^View ibmcloud/ }).click()
  await expect(page.getByRole('heading', { name: 'Device details', level: 1 })).toBeVisible()
  await expect(page.getByRole('heading', { name: longName, level: 2 })).toBeVisible()

  for (const width of [1280, 768, 390]) {
    await page.setViewportSize({ width, height: 900 })
    const overflow = await page.locator('.page-header__copy, .page-header__copy h1, .detail-layout > aside, .identity-block, .identity-block > h2, .metadata dd').evaluateAll((elements) => elements.flatMap((element) => {
      const rect = element.getBoundingClientRect()
      const parentRect = element.parentElement?.getBoundingClientRect()
      const escapesParent = parentRect ? rect.left < parentRect.left - 1 || rect.right > parentRect.right + 1 : false
      return element.scrollWidth > element.clientWidth + 1 || escapesParent
        ? [{ selector: element.tagName.toLowerCase(), clientWidth: element.clientWidth, scrollWidth: element.scrollWidth, left: rect.left, right: rect.right }]
        : []
    }))
    expect(overflow, `overflow at ${width}px`).toEqual([])
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
  }
})

test('compiled live artifact keeps the workspace usable on a compact viewport and across themes', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  await page.setViewportSize({ width: 390, height: 844 })
  await mockManagementApi(page, [controllerNetwork])

  await signIn(page)
  await expect(page).toHaveURL(/\/overview$/)
  await expect(page.getByRole('heading', { name: /Device status unavailable|devices? online/ })).toBeVisible()
  await page.getByRole('button', { name: 'Menu', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Use dark theme' })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)

  await page.getByRole('button', { name: 'Use dark theme' }).click()
  await expect(page.getByRole('button', { name: 'Use light theme' })).toBeVisible()
  expect(await page.evaluate(() => ({ theme: document.documentElement.dataset.theme, stored: window.localStorage.getItem('laneway-console-theme') }))).toEqual({ theme: 'dark', stored: 'dark' })


  await page.getByRole('dialog', { name: 'Navigation' }).getByRole('link', { name: 'Devices', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Devices', exact: true })).toBeVisible()

  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
  await page.getByRole('button', { name: 'Menu', exact: true }).click()
  await page.getByRole('dialog', { name: 'Navigation' }).getByRole('link', { name: 'People' }).click()
  await expect(page.getByRole('heading', { name: 'People' })).toBeVisible()
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBe(0)
})

test('compiled live Twingate inventory keeps resource details readable and keyboard selectable', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  const name = 'Production Kubernetes API for east region'
  const address = 'cluster-control-plane.production.east.example.internal'
  const alias = 'production-api.example.internal'
  const network = 'East production network'
  const tcp = 'TCP 443, 6443, 30000–32767'
  const udp = 'UDP all ports'
  await mockManagementApi(page, [controllerNetwork])
  await page.route('**/v1/admin/integrations/twingate', (route) =>
    route.fulfill({ headers: sessionHeaders(), json: { tenant: 'east', verified_at_unix_seconds: 1700000000 } }))
  await page.route('**/v1/admin/integrations/twingate/gateway', (route) => route.fulfill({
    headers: sessionHeaders(),
    json: {
      state: 'disabled', gateway_id: null, network_id: null, client_node_id: null,
      resource_id: null, destination: null, tcp_port: null, runtime_available: false, detail: null,
    },
  }))
  await page.route('**/v1/admin/integrations/twingate/resources', (route) => route.fulfill({
    headers: sessionHeaders(),
    json: {
      total_count: 1, next_cursor: null,
      resources: [{
        id: 'resource-east', name, alias, kind: 'KubernetesResource', active: true,
        address: { value: address }, remote_network: { name: network },
        protocols: {
          tcp: { policy: 'RESTRICTED', ports: [{ start: 443, end: 443 }, { start: 6443, end: 6443 }, { start: 30000, end: 32767 }] },
          udp: { policy: 'ALLOW_ALL', ports: [] }, allow_icmp: true,
        },
      }],
    },
  }))

  await signIn(page)
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  await page.getByRole('link', { name: /Twingate/ }).click()
  const bridge = page.getByRole('region', { name: 'Bridge access' })
  await expect(bridge.getByText('Worker unavailable', { exact: true })).toBeVisible()
  await expect(bridge.getByRole('button', { name: 'Check bridge status' })).toBeVisible()
  const inventory = page.getByRole('region', { name: 'Resources', exact: true })
  const checkbox = inventory.getByRole('checkbox', { name: `Select ${name}` })
  const row = inventory.getByRole('row').filter({ hasText: name })
  await expect(page.getByRole('heading', { name: 'east.twingate.com' })).toBeVisible()
  const values = [name, 'Kubernetes', address, alias, network, tcp, udp, 'ICMP', 'Active']
  for (const value of values) await expect(row.getByText(value, { exact: true })).toBeVisible()
  await page.evaluate(() => document.fonts.ready)

  for (const theme of ['light', 'dark']) {
    if (theme === 'dark') {
      await page.setViewportSize({ width: 1280, height: 900 })
      await page.getByLabel('Signed in administrator').click()
      await page.getByRole('button', { name: 'Use dark theme' }).click()
      await page.keyboard.press('Escape')
    }
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
    for (const width of [1280, 390]) {
      await page.setViewportSize({ width, height: 900 })
      const details = await row.evaluate((element, values) => {
        const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT)
        const bounds: Record<string, { top: number; bottom: number }> = {}
        const clipped: string[] = []
        while (walker.nextNode()) {
          const node = walker.currentNode
          const value = node.textContent?.trim() ?? ''
          const cell = node.parentElement?.closest('td')
          if (!values.includes(value) || !cell) continue
          const range = document.createRange()
          range.selectNodeContents(node)
          const text = range.getBoundingClientRect()
          bounds[value] = { top: text.top, bottom: text.bottom }
          // A text range retains its full width even when CSS clips it with an ellipsis.
          for (let parent = node.parentElement; parent; parent = parent.parentElement) {
            const rect = parent.getBoundingClientRect()
            if (parent === cell || getComputedStyle(parent).overflowX !== 'visible') {
              if (text.left < rect.left - 1 || text.right > rect.right + 1) clipped.push(value)
            }
            if (parent === cell) break
          }
        }
        return { bounds, clipped, pageWidth: document.documentElement.scrollWidth, firstRowOffset: element.getBoundingClientRect().top + window.scrollY }
      }, values)
      const context = `${theme} at ${width}px`
      expect(Object.keys(details.bounds).sort(), context).toEqual([...values].sort())
      const bridgeBounds = await bridge.boundingBox()
      expect(bridgeBounds?.y, context).toBeLessThan(details.firstRowOffset)
      expect(details.clipped, context).toEqual([])
      expect(details.pageWidth, context).toBeLessThanOrEqual(width)
      for (const [first, second] of [[name, 'Kubernetes'], [address, alias], [tcp, udp], [udp, 'ICMP']]) {
        expect(details.bounds[second].top, context).toBeGreaterThanOrEqual(details.bounds[first].bottom - 1)
      }

      await checkbox.focus()
      await page.keyboard.press('Space')
      await expect(checkbox).toBeChecked()
      await expect(inventory.getByRole('button', { name: 'Copy 1 selected' })).toBeVisible()
      await page.keyboard.press('Space')
      await expect(checkbox).not.toBeChecked()
      await expect(inventory.getByText('0 selected', { exact: true })).toBeVisible()
    }
  }
})

test('compiled live Twingate provisions and displays access from the bridge workspace', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  const resourceId = 'maintenance-host'
  const nodeId = '4'.repeat(32)
  const destination = '10.84.6.21'
  const gatewayStatus = {
    state: 'disabled', gateway_id: null as string | null, network_id: null as string | null,
    client_node_id: null as string | null, resource_id: null as string | null,
    destination: null as string | null, tcp_port: null as number | null, runtime_available: true, detail: null,
  }
  await mockManagementApi(page, [{ ...controllerNetwork, name: 'Operations' }], [], { name: 'Operations laptop' })
  await page.route('**/v1/admin/integrations/twingate', (route) =>
    route.fulfill({ headers: sessionHeaders(), json: { tenant: 'field-ops', verified_at_unix_seconds: Math.floor(Date.now() / 1000) } }))
  await page.route('**/v1/admin/integrations/twingate/gateway', (route) => {
    if (route.request().method() === 'PUT') {
      expect(route.request().postDataJSON()).toEqual({
        network_id: networkId, client_node_id: nodeId, resource_id: resourceId, tcp_port: 2222,
      })
      Object.assign(gatewayStatus, {
        state: 'ready', gateway_id: 'bridge', network_id: networkId, client_node_id: nodeId,
        resource_id: resourceId, destination, tcp_port: 2222,
      })
    }
    return route.fulfill({ headers: sessionHeaders(), json: gatewayStatus })
  })
  await page.route('**/v1/admin/integrations/twingate/resources', (route) => route.fulfill({
    headers: sessionHeaders(),
    json: {
      total_count: 2, next_cursor: null,
      resources: [
        {
          id: resourceId, name: 'Maintenance host', alias: null, kind: 'NetworkResource', active: true,
          address: { value: destination }, remote_network: { name: 'Plant network' },
          protocols: { tcp: { policy: 'RESTRICTED', ports: [{ start: 2222, end: 2222 }] }, udp: { policy: 'RESTRICTED', ports: [] }, allow_icmp: false },
        },
        {
          id: 'engineering', name: 'Engineering subnet', alias: null, kind: 'NetworkResource', active: true,
          address: { value: '10.84.12.0/24' }, remote_network: { name: 'Plant network' },
          protocols: { tcp: { policy: 'ALLOW_ALL', ports: [] }, udp: { policy: 'ALLOW_ALL', ports: [] }, allow_icmp: false },
        },
      ],
    },
  }))

  await signIn(page)
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  await page.getByRole('link', { name: /Twingate/ }).click()
  const bridge = page.getByRole('region', { name: 'Bridge access' })
  await bridge.getByRole('button', { name: 'Set up bridge' }).click()
  const choices = bridge.getByLabel('Twingate resource')
  await expect(choices.getByRole('option')).toHaveCount(2)
  await choices.selectOption(resourceId)
  await expect(bridge.getByLabel('SSH port')).toHaveValue('2222')
  await expect(bridge.getByLabel('Permitted client')).toHaveValue(nodeId)
  await bridge.getByRole('button', { name: 'Enable access' }).click()
  await expect(bridge.getByText('ssh -p 2222 USERNAME@' + destination)).toBeVisible()
  await expect(bridge.getByText('Operations laptop')).toBeVisible()
  await expect(bridge.getByText('Online', { exact: true })).toBeVisible()
  await page.setViewportSize({ width: 390, height: 920 })
  await expect(bridge.getByRole('button', { name: 'Copy command' })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390)
})

test('a two-tab logout wins over a racing session rotation', async ({ context }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  let revoked = false
  let releaseRotation!: () => void
  let markRotationStarted!: () => void
  const rotationRelease = new Promise<void>((resolve) => { releaseRotation = resolve })
  const rotationStarted = new Promise<void>((resolve) => { markRotationStarted = resolve })

  await context.route('**/v1/admin/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.pathname === '/v1/admin/auth/session') {
      return revoked ? route.fulfill({ status: 401, json: { error: 'invalid session family' } }) : route.fulfill({ json: sessionView() })
    }
    if (url.pathname === '/v1/admin/auth/state') return route.fulfill({ json: { state: 'sign_in' } })
    if (url.pathname === '/v1/admin/auth/session/rotate') {
      markRotationStarted()
      await rotationRelease
      return revoked ? route.fulfill({ status: 401, json: { error: 'invalid session family' } }) : route.fulfill({ json: sessionView('6'.repeat(32)) })
    }
    if (url.pathname === '/v1/admin/auth/logout') {
      revoked = true
      return route.fulfill({ status: 204, body: '' })
    }
    if (url.pathname === '/v1/admin/networks') return route.fulfill({ headers: sessionHeaders(), json: { networks: [] } })
    if (url.pathname === '/v1/admin/audit/page') return route.fulfill({ headers: sessionHeaders(), json: { events: [] } })
    return route.fulfill({ status: 404, json: { error: 'unexpected management request' } })
  })

  const rotatingTab = await context.newPage()
  const logoutTab = await context.newPage()
  await Promise.all([rotatingTab.goto('/overview'), logoutTab.goto('/overview')])
  await expect(rotatingTab.getByLabel('Signed in administrator')).toContainText('console-owner')
  await expect(logoutTab.getByLabel('Signed in administrator')).toContainText('console-owner')

  await rotatingTab.getByLabel('Signed in administrator').click()
  await rotatingTab.getByRole('button', { name: 'Refresh session' }).click()
  await rotationStarted
  await logoutTab.getByLabel('Signed in administrator').click()
  await logoutTab.getByRole('button', { name: 'Sign out' }).click()
  await expect(logoutTab.getByRole('heading', { name: 'Sign in to Laneway' })).toBeVisible()
  releaseRotation()
  await expect(rotatingTab.getByRole('heading', { name: 'Sign in to Laneway' })).toBeVisible()
  await rotatingTab.reload()
  await expect(rotatingTab.getByRole('heading', { name: 'Sign in to Laneway' })).toBeVisible()
  await expect(rotatingTab.getByLabel('Signed in administrator')).toHaveCount(0)
})

test('a stale rotation Set-Cookie is reconciled across two tabs after a newer sign-in', async ({ context }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  const cookieA = 'cookie-a'
  const cookieB = 'cookie-b'
  const cookieC = 'cookie-c'
  const sessionA = sessionId
  const sessionB = '6'.repeat(32)
  const sessionC = '7'.repeat(32)
  const sessions = new Map([
    [cookieA, sessionView(sessionA, 'session-a')],
    [cookieB, sessionView(sessionB, 'session-b')],
    [cookieC, sessionView(sessionC, 'session-c')],
  ])
  const restoredCookies: Array<string | undefined> = []
  let releaseRotation!: () => void
  let markRotationStarted!: () => void
  const rotationRelease = new Promise<void>((resolve) => { releaseRotation = resolve })
  const rotationStarted = new Promise<void>((resolve) => { markRotationStarted = resolve })

  await context.addCookies([{ name: browserSessionCookieName, value: cookieA, domain: '127.0.0.1', path: '/', httpOnly: true, secure: true, sameSite: 'Strict' }])
  await context.route('**/v1/admin/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const activeCookie = requestCookieValue(request.headers().cookie, browserSessionCookieName)
    const activeSession = activeCookie ? sessions.get(activeCookie) : undefined
    if (url.pathname === '/v1/admin/auth/session') {
      restoredCookies.push(activeCookie)
      return activeSession
        ? route.fulfill({ json: activeSession })
        : route.fulfill({ status: 401, json: { error: 'unauthorized' } })
    }
    if (url.pathname === '/v1/admin/auth/state') return route.fulfill({ json: { state: 'sign_in' } })
    if (url.pathname === '/v1/admin/auth/login') {
      return route.fulfill({ headers: { 'Set-Cookie': browserSessionSetCookie(cookieB) }, json: sessions.get(cookieB) })
    }
    if (url.pathname === '/v1/admin/auth/session/rotate') {
      markRotationStarted()
      await rotationRelease
      return route.fulfill({ headers: { 'Set-Cookie': browserSessionSetCookie(cookieC) }, json: sessions.get(cookieC) })
    }
    if (url.pathname === '/v1/admin/auth/logout') {
      return route.fulfill({ status: 204, headers: { 'Set-Cookie': `${browserSessionCookieName}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict` }, body: '' })
    }
    if (url.pathname === '/v1/admin/networks') {
      return activeSession
        ? route.fulfill({ headers: sessionHeaders(activeSession.session_id), json: { networks: [] } })
        : route.fulfill({ status: 401, json: { error: 'unauthorized' } })
    }
    if (url.pathname === '/v1/admin/audit/page') {
      return activeSession
        ? route.fulfill({ headers: sessionHeaders(activeSession.session_id), json: { events: [] } })
        : route.fulfill({ status: 401, json: { error: 'unauthorized' } })
    }
    return route.fulfill({ status: 404, json: { error: 'unexpected management request' } })
  })

  const rotatingTab = await context.newPage()
  const loginTab = await context.newPage()
  await Promise.all([rotatingTab.goto('/overview'), loginTab.goto('/overview')])
  await expect(rotatingTab.getByLabel('Signed in administrator')).toContainText('session-a')
  await expect(loginTab.getByLabel('Signed in administrator')).toContainText('session-a')

  await rotatingTab.getByLabel('Signed in administrator').click()
  await rotatingTab.getByRole('button', { name: 'Refresh session' }).click()
  await rotationStarted
  await loginTab.getByLabel('Signed in administrator').click()
  await loginTab.getByRole('button', { name: 'Sign out' }).click()
  await expect(loginTab.getByRole('heading', { name: 'Sign in to Laneway' })).toBeVisible()
  await loginTab.getByLabel('Username').fill('console-owner')
  await loginTab.getByLabel('Password').fill(password)
  await loginTab.getByRole('button', { name: 'Sign in' }).click()
  await expect(loginTab.getByLabel('Signed in administrator')).toContainText('session-b')
  await expect(rotatingTab.getByLabel('Signed in administrator')).toContainText('session-b')

  releaseRotation()

  await expect(rotatingTab.getByLabel('Signed in administrator')).toContainText('session-c')
  await expect(loginTab.getByLabel('Signed in administrator')).toContainText('session-c')
  const cookie = (await context.cookies()).find((candidate) => candidate.name === browserSessionCookieName)
  expect(cookie?.value).toBe(cookieC)
  expect(restoredCookies).toContain(cookieB)
  expect(restoredCookies).toContain(cookieC)

  await Promise.all([rotatingTab.reload(), loginTab.reload()])
  await expect(rotatingTab.getByLabel('Signed in administrator')).toContainText('session-c')
  await expect(loginTab.getByLabel('Signed in administrator')).toContainText('session-c')
})

test('instance search opens inventory details and keeps setup keyboard accessible', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  await mockManagementApi(page, [controllerNetwork])
  await signIn(page)
  await page.getByRole('link', { name: /View all devices/ }).click()
  await expect(page).toHaveURL(/networks\?view=nodes/)
  await page.getByRole('button', { name: 'Quick find' }).click()
  const search = page.getByRole('combobox', { name: 'Search this instance' })
  await search.fill('private operator')
  await search.press('Enter')
  await expect(page).toHaveURL(new RegExp('/users/' + accessUserId + '$'))
  await expect(page.getByRole('dialog')).not.toBeVisible()
  await page.getByRole('link', { name: 'Overview', exact: true }).click()
  await expect(page).toHaveURL(/\/overview$/)
  await expect(page.getByRole('link', { name: 'View all devices' })).toBeVisible()
  await page.getByRole('link', { name: 'Add device', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Add device', exact: true })).toBeVisible()
  await page.getByRole('link', { name: /Pair a Mac/ }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Pair a Mac', exact: true })).toBeVisible()
  await page.getByRole('link', { name: /Private operator/ }).press('Enter')
  await expect(page.getByLabel('Mac pairing code')).toBeVisible()
  await expect(page.getByLabel('Check code')).toBeVisible()
})

test('overview separates offline devices, open alerts and expiring certificates', async ({ page }) => {
  test.skip(expectedMode !== 'live', 'Live artifact contract')
  await mockManagementApi(page, [controllerNetwork])
  const node = '4'.repeat(32)
  const now = Math.floor(Date.now() / 1000)
  const cert = { certificate_id: '8'.repeat(32), serial: 'ab01ab01', network_id: networkId, node_id: node,
    not_before_unix_seconds: now - 400, not_after_unix_seconds: now + 345600, created_at_unix_seconds: now - 400 }
  const responses = {
    'node-locations': { node_locations: [{ node_id: node, online: false, last_seen_unix_seconds: now - 1000 }] },
    certificates: { certificates: [cert, { ...cert, certificate_id: '7'.repeat(32), serial: 'abcd1234', revoked_at_unix_seconds: now - 10 }] },
    alerts: { alerts: [{ alert_id: '9'.repeat(32), network_id: networkId, node_id: node, summary: 'Device reports stopped', state: 'open', updated_at: now - 120 }] },
  }
  for (const [path, json] of Object.entries(responses)) {
    await page.route('**/networks/' + networkId + '/' + path + '*', route => route.fulfill({ headers: sessionHeaders(), json }))
  }
  await signIn(page)
  await expect(page.getByRole('heading', { name: '0 of 1 device online' })).toBeVisible()
  await expect(page.getByText('Device reports stopped')).toBeVisible()
  await expect(page.getByText(/approved route depends/)).toBeVisible()
  await expect(page.getByText('Connected', { exact: true })).toHaveCount(0)
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 844 })
    await expect(page.getByText('1 certificate expires within 30 days')).toBeVisible()
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
  }
  await page.getByText('Device reports stopped').click()
  await expect(page.getByLabel('Find a device or alert')).toHaveValue(node)
  await expect(page.getByRole('button', { name: 'Acknowledge' })).toBeVisible()
  await page.goBack()
  await page.getByText('1 certificate expires within 30 days').click()
  await expect(page.getByText('Expiring soon', { exact: true })).toBeVisible()
  await expect(page.getByText('abcd1234')).toHaveCount(0)
  await page.getByRole('button', { name: 'Clear filter' }).click()
  await page.getByLabel('Record visibility').selectOption('all')
  await expect(page.getByText('abcd1234')).toHaveCount(1)
})
