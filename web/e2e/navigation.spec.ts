import { expect, test } from '@playwright/test'
import {
  applicationName,
  environmentId,
  mockApplicationReads,
  mockPopulatedOverview,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { product } from './helpers/product'
import { expectDisclosureNavigation, switchToBeta } from './helpers/navigation'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test('retains navigation after a failed catalog poll and clears a revoked selection', async ({
  page,
}) => {
  await page.clock.install()
  let unavailable = false
  let revoked = false
  let failedReads = 0
  await page.route(
    (url) => url.pathname === '/api/v1/environments',
    (route) => {
      if (unavailable) {
        failedReads++
        return route.fulfill({
          status: 503,
          json: {
            status: 503,
            title: 'Unavailable',
            detail: 'Environment catalog unavailable',
            errors: [],
          },
        })
      }
      const items = revoked
        ? []
        : [{ id: environmentId, name: 'Alpha', role: 'owner' }]
      return route.fulfill({
        json: { items, total: items.length, limit: 100, offset: 0 },
      })
    },
  )
  await page.goto(`/environments/${environmentId}/audit`)
  const navigation = page.getByRole('navigation', {
    name: 'Primary navigation',
  })
  const selected = page.getByRole('button', { name: /Environment.*Alpha/ })
  await expect(selected).toBeVisible()
  await expect(
    navigation.getByRole('link', { name: 'Audit', exact: true }),
  ).toBeVisible()

  unavailable = true
  await page.clock.runFor(30_100)
  await expect.poll(() => failedReads).toBeGreaterThan(0)
  await page.clock.runFor(2_000)
  await expect.poll(() => failedReads).toBeGreaterThan(1)
  await expect(selected).toBeVisible()
  await expect(
    navigation.getByRole('link', { name: 'Audit', exact: true }),
  ).toBeVisible()

  unavailable = false
  revoked = true
  await page.clock.runFor(30_000)
  await expect(page).toHaveURL(/\/environments\/?$/)
  await expect(
    page.getByRole('button', { name: /Environment.*No environment/ }),
  ).toBeVisible()
  await expect(
    navigation.getByRole('link', { name: 'Audit', exact: true }),
  ).toHaveCount(0)
})

for (const outcome of ['success', 'failure'] as const) {
  test(`restored environment navigation waits for a ${outcome} catalog refresh`, async ({
    page,
  }) => {
    await page.clock.install()
    const beta = '22222222-2222-4222-8222-222222222222'
    let includeBeta = true
    let hold = false
    let failed = outcome === 'failure'
    let heldReads = 0
    let release!: () => void
    const pending = new Promise<void>((resolve) => {
      release = resolve
    })
    await page.route(
      (url) => url.pathname === '/api/v1/environments',
      async (route) => {
        if (hold) {
          heldReads++
          await pending
          if (failed)
            return route.fulfill({
              status: 503,
              json: {
                status: 503,
                title: 'Unavailable',
                detail: 'Environment catalog unavailable',
                errors: [],
              },
            })
        }
        const items = [
          { id: environmentId, name: 'Alpha', role: 'owner' },
          ...(includeBeta ? [{ id: beta, name: 'Beta', role: 'owner' }] : []),
        ]
        return route.fulfill({
          json: { items, total: items.length, limit: 100, offset: 0 },
        })
      },
    )
    await page.goto(`/environments/${beta}/audit`)
    await page.getByRole('button', { name: /Environment.*Beta/ }).click()
    const switchRefresh = page.waitForResponse('**/api/v1/environments?*')
    await page.getByRole('button', { name: 'Alpha', exact: true }).click()
    await switchRefresh
    await expect(page).toHaveURL(`/environments/${environmentId}`)
    const selection = page.getByRole('button', { name: /Environment.*Alpha/ })
    await expect(selection).toBeVisible()
    includeBeta = false
    await page.clock.runFor(31_000)
    await selection.click()
    await expect(
      page.getByRole('button', { name: 'Beta', exact: true }),
    ).toHaveCount(0)
    await page.keyboard.press('Escape')
    includeBeta = true
    hold = true
    try {
      await page.goBack()
      await expect.poll(() => heldReads).toBeGreaterThan(0)
      await page.clock.runFor(1_100)
      await expect(page).toHaveURL(`/environments/${beta}/audit`)
    } finally {
      release()
    }
    if (outcome === 'failure') {
      await page.clock.runFor(2_000)
      await expect(
        page.getByText('Application request failed', { exact: true }),
      ).toBeVisible()
      await expect(page).toHaveURL(`/environments/${beta}/audit`)
      failed = false
      await page.getByRole('button', { name: 'Try again', exact: true }).click()
    }
    await expect(
      page.getByRole('button', { name: /Environment.*Beta/ }),
    ).toBeVisible()
    await expect(page).toHaveURL(`/environments/${beta}/audit`)
  })
}

test('known environment filters remain responsive during a catalog refresh', async ({
  page,
}) => {
  await page.clock.install()
  const items = [{ id: environmentId, name: 'Alpha', role: 'owner' }]
  await mockEnvironmentCatalog(page, items)
  await page.goto(`/environments/${environmentId}/audit`)
  await expect(
    page.getByRole('button', { name: /Environment.*Alpha/ }),
  ).toBeVisible()
  const input = page.getByRole('searchbox', { name: 'Resource', exact: true })
  await expect(input).toBeVisible()
  let release!: () => void
  let heldReads = 0
  const pending = new Promise<void>((resolve) => {
    release = resolve
  })
  await page.route(
    (url) => url.pathname === '/api/v1/environments',
    async (route) => {
      heldReads++
      await pending
      return route.fulfill({
        json: { items, total: items.length, limit: 100, offset: 0 },
      })
    },
  )
  try {
    await input.press('a')
    await expect(page).toHaveURL(`/environments/${environmentId}/audit?q=a`)
    expect(heldReads).toBe(0)
    await page.clock.fastForward(30_001)
    await expect.poll(() => heldReads).toBeGreaterThan(0)
    await expect(input).toHaveValue('a')
    await input.press('b')
    await expect(input).toHaveValue('ab')
    await expect(page).toHaveURL(`/environments/${environmentId}/audit?q=ab`)
  } finally {
    release()
  }
  await expect(input).toHaveValue('ab')
})

test('header disclosures keep ordinary Tab navigation and Escape focus return', async ({
  page,
}) => {
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.goto(`/environments/${environmentId}/audit`)

  await expectDisclosureNavigation(
    page.getByRole('button', { name: /Environment.*Alpha/ }),
    page.getByRole('button', { name: 'Alpha', exact: true }),
  )
  await expectDisclosureNavigation(
    page.getByRole('button', { name: 'Open session menu' }),
    page.getByRole('button', { name: 'Change password' }),
  )
})

test('switches environment context from an audit deep link and remembers the destination', async ({
  page,
}) => {
  const secondEnvironmentId = '22222222-2222-4222-8222-222222222222'
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'viewer' },
    { id: secondEnvironmentId, name: 'Beta', role: 'viewer' },
  ])
  await page.goto(`/environments/${environmentId}/audit?q=review`)
  await expect(
    page.getByRole('heading', { name: 'Audit trail', exact: true }),
  ).toBeVisible()
  await expect(page).toHaveTitle(`Audit – ${applicationName}`)
  await switchToBeta(page, secondEnvironmentId)
})

test('keeps the authenticated header usable at the compact viewport width', async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 640 })
  await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])

  await page.goto('/')

  await page.getByRole('button', { name: 'Open primary navigation' }).click()
  await expect(
    page
      .getByRole('dialog')
      .getByRole('button', { name: /Environment.*Alpha/ }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Open session menu' }).click()
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()
  expect(
    await page.evaluate(
      () =>
        document.documentElement.scrollWidth <=
        document.documentElement.clientWidth,
    ),
  ).toBe(true)
})

test('scoped access retains overview and audit without environment administration', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 900 })
  await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])
  await mockPopulatedOverview(page)
  await page.goto('/')
  await expect(page).toHaveURL('/')
  await expect(
    page.getByRole('heading', { name: 'Alpha', exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Scoped access', { exact: true })).toBeVisible()
  const navigation = page.getByRole('navigation', {
    name: 'Primary navigation',
  })
  const scopedLinks = ['Overview', ...product.environmentLinks, 'Audit']
  await expect(navigation.getByRole('link')).toHaveText(scopedLinks)
  await navigation.getByRole('link', { name: 'Audit', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'Audit trail', exact: true }),
  ).toBeVisible()
  await page.setViewportSize({ width: 375, height: 812 })
  await page.getByRole('button', { name: 'Open primary navigation' }).click()
  const sheet = page.getByRole('dialog', { name: 'Navigation' })
  await expect(
    sheet
      .getByRole('navigation', { name: 'Primary navigation' })
      .getByRole('link'),
  ).toHaveText(scopedLinks)
})
