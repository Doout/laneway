import { execFileSync } from 'node:child_process'
import { expect, test } from '@playwright/test'
import { checkConsoleViews, checkLayout } from './live-accessibility'

const liveURL = process.env.LANEWAY_LIVE_E2E_URL
const username = process.env.LANEWAY_LIVE_E2E_USERNAME
const password = process.env.LANEWAY_LIVE_E2E_PASSWORD
const requestedNetworkId = process.env.LANEWAY_LIVE_E2E_NETWORK_ID
const pin = process.env.LANEWAY_LIVE_E2E_LOCAL_PIN
const controllerHost = liveURL ? new URL(liveURL).host : ''

// This file handles real credentials and one-time secrets. Never persist a
// browser recording or failure capture containing them.
test.use({
  baseURL: liveURL, trace: 'off', screenshot: 'off', video: 'off',
  launchOptions: pin && liveURL && new URL(liveURL).hostname === '127.0.0.1'
    ? { args: [`--ignore-certificate-errors-spki-list=${pin}`] } : {},
})

test.describe('live controller console', () => {
  test.skip(!liveURL || !username || !password || !pin, 'Run the disposable controller test from web/scripts/live-controller.mjs.')

  test('authenticates with a browser session, loads real inventory, and issues real one-time credentials', async ({ page }) => {
    const fullAudit = process.env.LANEWAY_UI_AUDIT === '1'
    test.setTimeout(fullAudit ? 300000 : 60000)
    expect(new URL(liveURL!).hostname).toEqual('127.0.0.1')
    await page.addInitScript(() => {
      window.localStorage.setItem('laneway-console-admin-token', 'legacy-secret')
      window.sessionStorage.setItem('laneway-console-operator', 'Legacy Name')
    })
    await page.goto('/sign-in')
    expect(await page.evaluate(() => [window.localStorage.getItem('laneway-console-admin-token'), window.sessionStorage.getItem('laneway-console-operator')])).toEqual([null, null])
    await expect(page.getByLabel(/administrator token|controller address|operator label/i)).toHaveCount(0)
    await expect(page.getByLabel('Username')).toBeVisible()
    if (fullAudit) await checkLayout(page)
    await page.getByLabel('Username').fill(username!)
    await page.getByLabel('Password').fill(password!)
    await page.getByRole('button', { name: 'Sign in' }).click()

    await expect(page).toHaveURL(/\/overview$/)
    await expect(page.getByRole('heading', { name: /Connect your first device|Device status unavailable|devices? online/ })).toBeVisible()
    await expect(page.getByLabel('Signed in administrator')).toContainText(username!)
    await expect(page.getByRole('note', { name: 'Demo data notice' })).toHaveCount(0)
    const networkResult = await page.evaluate(async () => {
      const response = await fetch('/v1/admin/networks?limit=100')
      if (!response.ok) throw new Error(`Inventory returned ${response.status}`)
      return response.json()
    }) as { networks: Array<{ network_id: string; name: string }> }
    expect(networkResult.networks.length).toBeGreaterThan(0)
    const selectedNetwork = requestedNetworkId
      ? networkResult.networks.find((network) => network.network_id === requestedNetworkId)
      : networkResult.networks.at(0)
    expect(selectedNetwork).toBeDefined()
    await expect(page.getByText(selectedNetwork!.name, { exact: false }).first()).toBeVisible()

    const suffix = Date.now()
    const durable = `live-e2e-${suffix}`
    const device = `live-e2e-user-${suffix}`
    await page.goto('/nodes/new')
    await page.getByRole('link', { name: /Server or connector/ }).click()
    await page.getByLabel('Server or connector name').fill(durable)
    await page.getByRole('button', { name: 'Issue token' }).click()
    await expect(page).toHaveURL(/\/nodes\/new\/token$/)
    await expect(page.getByText(`sudo laneway node install ${controllerHost} --token-file ./laneway.code`, { exact: false })).toBeVisible()
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Token unavailable' })).toBeVisible()

    const network = `/v1/admin/networks/${selectedNetwork!.network_id}`
    const denied = await page.evaluate(async path => (await fetch(path, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'Missing CSRF' }),
    })).status, `${network}/teams`)
    expect(denied).toBe(403)

    const catalog = await page.context().newPage()
    const service = `Web ${suffix}`
    async function prepareService() {
      await catalog.goto('/access/catalog')
      await catalog.getByRole('button', { name: 'Add resource or service' }).click()
      await catalog.getByLabel('Type', { exact: true }).selectOption('service')
      await catalog.getByLabel('Name', { exact: true }).fill(service)
      await catalog.getByLabel('Ports', { exact: true }).fill('443')
    }
    await prepareService()
    await page.goto('/users/new')
    await page.getByLabel('Name', { exact: true }).fill(`Person ${suffix}`)
    await page.getByRole('button', { name: 'Create user' }).click()
    await expect(page.getByRole('link', { name: 'Add device' })).toBeVisible()

    const conflict = catalog.waitForResponse(response => response.url().includes('/services?expected_configuration_epoch='))
    await catalog.getByRole('button', { name: 'Create service' }).click()
    expect((await conflict).status()).toBe(409)
    await expect(catalog.getByText(/network configuration changed/i)).toBeVisible()
    await prepareService()
    // Lose the response after commit. Reloading must reveal the saved service.
    await catalog.route('**/services?expected_configuration_epoch=*', async route => {
      const saved = await route.fetch()
      expect(saved.ok()).toBe(true)
      await route.abort('connectionfailed')
    }, { times: 1 })
    await catalog.getByRole('button', { name: 'Create service' }).click()
    await expect(catalog.getByText(/refresh and check what was saved/i)).toBeVisible()
    await catalog.reload()
    await expect(catalog.getByText(service, { exact: true })).toHaveCount(1)
    await catalog.close()

    await page.reload()
    await page.getByRole('link', { name: 'Add device' }).click()
    await page.getByLabel('Device name').fill(device)
    await page.getByLabel('Enrollment', { exact: true }).selectOption('ephemeral')
    await page.getByLabel('Lease duration (hours)').fill('24')
    await page.getByRole('button', { name: 'Issue token' }).click()
    await expect(page).toHaveURL(/\/users\/[0-9a-f]+\/enroll\/token$/)
    await expect(page.getByText(`laneway connect ${controllerHost} --ephemeral`, { exact: true })).toBeVisible()
    await page.getByText('Use a token file instead').click()
    await expect(page.getByText(`laneway connect ${controllerHost} --ephemeral --token-file ./laneway.code`, { exact: false })).toBeVisible()

    await page.goto('/users')
    await page.getByRole('link', { name: 'Invitations', exact: true }).click()
    for (const name of [device, durable]) {
      const row = page.locator('.access-grant-row').filter({ has: page.getByText(name, { exact: true }) })
      page.once('dialog', dialog => dialog.accept())
      const revoked = page.waitForResponse(response => response.url().endsWith('/revoke'))
      await row.getByRole('button', { name: 'Cancel invitation' }).click()
      expect((await revoked).ok()).toBe(true)
      await expect(page.getByRole('button', { name: 'Refresh invitations' })).toBeEnabled()
      await expect(row).toHaveCount(0)
    }

    // Redeem a real remembered invitation without changing system networking.
    await page.goto('/users')
    await page.getByRole('link', { name: /Morgan/ }).click()
    const owner = new URL(page.url()).pathname.split('/').at(-1)!
    await page.getByRole('link', { name: 'Add device' }).click()
    await page.getByLabel('Device name').fill('Personal laptop')
    await page.getByLabel('Enrollment', { exact: true }).selectOption('remembered')
    await expect(page.getByLabel('Access after sign-in')).toHaveValue('review')
    const issuing = page.waitForResponse(response => response.url().endsWith('/enrollment-tokens') && response.request().method() === 'POST')
    await page.getByRole('button', { name: 'Issue token' }).click()
    const invitation = await (await issuing).json()
    expect(invitation.start_restricted).toBe(true)
    await expect(page.getByText(`laneway connect ${controllerHost} --remembered`, { exact: true })).toBeVisible()
    const csr = execFileSync('openssl', ['req', '-new', '-newkey', 'ed25519', '-nodes', '-keyout', '/dev/null',
      '-subj', '/CN=test-device', '-outform', 'DER'])
    // EnrollmentRequest fields 1 and 2, with the network and remembered class pinned.
    expect(csr.length).toBeGreaterThanOrEqual(128)
    expect(csr.length).toBeLessThan(16384)
    const enrollment = Buffer.concat([
      Buffer.from([10, 43]), Buffer.from(invitation.enrollment_token),
      Buffer.from([18, (csr.length & 127) | 128, csr.length >> 7]), csr,
      Buffer.from([34, 16]), Buffer.from(selectedNetwork!.network_id, 'hex'), Buffer.from([40, 3]),
    ])
    const joined = await page.request.post('/v1/enroll', { data: enrollment, headers: { 'Content-Type': 'application/x-protobuf' } })
    expect(joined.status()).toBe(201)
    await expect(page.getByRole('link', { name: 'Review device access' })).toBeVisible({ timeout: 15000 })
    await page.goto('/invitations')
    await page.getByRole('link', { name: 'Review device access' }).click()
    await expect(page.locator('.device-access')).toContainText('Morgan · No grants selected')
    const source = new URL(page.url()).pathname.split('/').at(-1)!
    await page.getByRole('button', { name: 'Edit access' }).click()
    await expect(page.getByRole('checkbox', { name: /Entire private network/ })).not.toBeChecked()
    await page.getByRole('checkbox', { name: /Office files/ }).check()
    const initialSize = page.viewportSize()!
    await page.setViewportSize({ width: 375, height: 812 })
    await expect(page.getByRole('button', { name: 'Save device access' })).toBeEnabled()
    await checkLayout(page)
    await page.setViewportSize(initialSize)
    await page.getByRole('button', { name: 'Save device access' }).click()
    await expect(page.getByText(/Access saved/)).toBeVisible()
    await page.reload()
    await expect(page.getByText(/1 of 2 grants selected/)).toBeVisible()
    await page.getByRole('link', { name: 'Check access' }).click()
    await expect(page.getByLabel('Source device')).toHaveValue(source)
    await page.getByLabel('Destination IP').fill(process.env.LANEWAY_LIVE_E2E_OFFICE!)
    const check = page.getByRole('button', { name: 'Check access' })
    await check.click()
    await expect(page.getByRole('heading', { name: /Denied by policy/ })).toBeVisible()
    await page.getByLabel('Port', { exact: true }).fill('445')
    await check.click()
    await expect(page.getByRole('heading', { name: /Allowed by policy/ })).toBeVisible()

    if (fullAudit) await checkConsoleViews(page, owner, source)
    await page.getByLabel('Signed in administrator').click()
    await page.getByRole('button', { name: 'Sign out' }).click()
    await expect(page).toHaveURL(/\/sign-in$/)
    await expect(page.getByLabel('Signed in administrator')).toHaveCount(0)
  })
})
