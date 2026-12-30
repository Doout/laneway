import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

// The loopback controller contains one-use credentials. Never persist a browser
// trace, a screenshot, HTML, or the contents of an offending element here.
export async function checkLayout(page: Page) {
  await page.evaluate(() => document.fonts.ready)
  const viewport = await page.evaluate(() => ({
    width: window.innerWidth, content: document.documentElement.scrollWidth,
  }))
  expect(viewport.content).toBeLessThanOrEqual(viewport.width)
  const audit = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa']).analyze()
  expect(audit.violations.map(v => ({ id: v.id, targets: v.nodes.map(node => node.target) }))).toEqual([])
}

export async function checkConsoleViews(page: Page, owner: string, device: string) {
  const profile = '/users/' + owner
  const details = '/nodes/' + device
  const views = [
    '/overview', '/networks?view=nodes', '/networks?view=map',
    '/nodes/new', '/nodes/new?type=mac', '/nodes/new?type=server',
    profile + '/enroll?type=mac', profile + '/enroll',
    details, details + '/capabilities', details + '/revoke',
    '/users', profile, profile + '/grants/new?device=' + device, '/users/new',
    '/teams', '/teams/new', '/invitations', '/access/catalog', '/routes',
    '/routes/new', '/access/grants', '/access', '/access/new', '/access/check?device=' + device,
    '/audit', '/settings', '/security', '/networks', '/infrastructure',
    '/infrastructure/relays/new', '/applications', '/infrastructure/integrations/twingate',
  ]
  const initialSize = page.viewportSize()!
  for (const [width, theme] of [[1360, 'light'], [375, 'dark']] as const) {
    await page.setViewportSize({ width, height: 860 })
    await page.evaluate(value => localStorage.setItem('laneway-console-theme', value), theme)
    for (const view of views) {
      await test.step(theme + ' ' + view.replaceAll(owner, ':owner').replaceAll(device, ':device'), async () => {
        await page.goto(view)
        const heading = page.locator('main h1').first()
        await expect(heading).toBeVisible()
        await expect(heading).not.toHaveText(/not found|access denied|unavailable|sign in/i)
        if (view === details) await page.getByRole('button', { name: 'Edit access' }).click()
        if (view === '/invitations') await expect(page.getByRole('link', { name: 'Review device access' })).toBeVisible()
        await checkLayout(page)
      })
    }
  }
  await page.setViewportSize(initialSize)
  await page.goto('/overview')
}
