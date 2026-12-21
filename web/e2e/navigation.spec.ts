import { expect, test } from '@playwright/test'
import {
  environmentId,
  mockApplicationReads,
  session,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test('retains navigation after a failed catalog poll and clears a revoked selection', async ({
  page,
}) => {
  await page.clock.install()
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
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
  await page.goto(`/environments/${environmentId}/servers`)
  const navigation = page.getByRole('navigation', {
    name: 'Primary navigation',
  })
  const selected = page.getByRole('button', { name: /Environment.*Alpha/ })
  await expect(selected).toBeVisible()
  await expect(
    navigation.getByRole('link', { name: 'DNS', exact: true }),
  ).toBeVisible()

  unavailable = true
  await page.clock.runFor(30_100)
  await expect.poll(() => failedReads).toBeGreaterThan(0)
  await page.clock.runFor(2_000)
  await expect.poll(() => failedReads).toBeGreaterThan(1)
  await expect(selected).toBeVisible()
  await expect(
    navigation.getByRole('link', { name: 'DNS', exact: true }),
  ).toBeVisible()

  unavailable = false
  revoked = true
  await page.clock.runFor(30_000)
  await expect(page).toHaveURL(/\/environments\/?$/)
  await expect(
    page.getByRole('button', { name: /Environment.*No environment/ }),
  ).toBeVisible()
  await expect(
    navigation.getByRole('link', { name: 'DNS', exact: true }),
  ).toHaveCount(0)
})

for (const outcome of ['success', 'failure'] as const) {
  test(`restored environment navigation waits for a ${outcome} catalog refresh`, async ({
    page,
  }) => {
    await page.clock.install()
    const beta = '22222222-2222-4222-8222-222222222222'
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ json: session }),
    )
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
    await page.goto(`/environments/${beta}/servers`)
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
      await expect(page).toHaveURL(`/environments/${beta}/servers`)
    } finally {
      release()
    }
    if (outcome === 'failure') {
      await page.clock.runFor(2_000)
      await expect(
        page.getByText('Application request failed', { exact: true }),
      ).toBeVisible()
      await expect(page).toHaveURL(`/environments/${beta}/servers`)
      failed = false
      await page.getByRole('button', { name: 'Try again', exact: true }).click()
    }
    await expect(
      page.getByRole('button', { name: /Environment.*Beta/ }),
    ).toBeVisible()
    await expect(page).toHaveURL(`/environments/${beta}/servers`)
  })
}

test('known environment filters remain responsive during a catalog refresh', async ({
  page,
}) => {
  await page.clock.install()
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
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
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.goto(`/environments/${environmentId}/servers`)

  const disclosures = [
    {
      trigger: page.getByRole('button', { name: /Environment.*Alpha/ }),
      firstAction: page.getByRole('button', { name: 'Alpha', exact: true }),
    },
    {
      trigger: page.getByRole('button', { name: 'Open session menu' }),
      firstAction: page.getByRole('button', { name: 'Change password' }),
    },
  ]
  for (const { trigger, firstAction } of disclosures) {
    await expect(trigger).not.toHaveAttribute('aria-haspopup')
    await trigger.focus()
    await trigger.press('Enter')
    await expect(trigger).toHaveAttribute('aria-expanded', 'true')
    await trigger.press('Tab')
    await expect(firstAction).toBeFocused()
    await firstAction.press('Escape')
    await expect(trigger).toHaveAttribute('aria-expanded', 'false')
    await expect(trigger).toBeFocused()
  }
})

test('switches environment context from an opaque zone deep link and remembers the destination', async ({
  page,
}) => {
  const secondEnvironmentId = '22222222-2222-4222-8222-222222222222'
  const serverId = '33333333-3333-4333-8333-333333333333'
  const primaryServer = {
    role: 'viewer' as const,
    id: serverId,
    environment_id: environmentId,
    name: 'Primary DNS',
    provider: 'fixture-dns',
    provider_name: 'Fixture DNS',
    settings: {
      base_url: 'https://dns.example.test',
      server_id: 'localhost',
    },
    credential_configured: true,
    configured_fields: ['base_url', 'server_id', 'api_key'],
    last_test_status: 'passed' as const,
    last_test_code: 'ok',
    last_tested_at: '2026-01-01T00:00:00Z',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  await page.route(
    (url) => url.pathname === `/api/v1/environments/${environmentId}/servers`,
    (route) =>
      route.fulfill({
        json: {
          items: [primaryServer],
          total: 1,
          limit: 100,
          offset: 0,
        },
      }),
  )
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'viewer' },
    { id: secondEnvironmentId, name: 'Beta', role: 'viewer' },
  ])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        ...session,
      },
    }),
  )
  await page.route(`**/api/v1/environments/${secondEnvironmentId}`, (route) =>
    route.fulfill({
      json: {
        id: secondEnvironmentId,
        name: 'Beta',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    }),
  )
  await page.route(
    (url) =>
      new URL(url).pathname ===
      `/api/v1/environments/${secondEnvironmentId}/servers`,
    (route) =>
      route.fulfill({ json: { items: [], total: 0, limit: 100, offset: 0 } }),
  )
  await page.route(
    (url) =>
      new URL(url).pathname ===
      `/api/v1/environments/${secondEnvironmentId}/audit-events`,
    (route) => route.fulfill({ json: { items: [], next_cursor: null } }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}`,
    (route) => route.fulfill({ json: primaryServer }),
  )
  await page.route(
    (url) =>
      new URL(url).pathname ===
      `/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent('opaque/zone.')}`,
    (route) =>
      route.fulfill({
        json: {
          role: 'viewer',
          id: 'opaque/zone.',
          name: 'opaque/zone.',
          kind: 'native',
          serial: 1,
          rrsets: [],
        },
      }),
  )
  await page.route(
    (url) =>
      new URL(url).pathname ===
      `/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent('opaque/zone.')}/dnssec`,
    (route) => route.fulfill({ json: { enabled: false, active: false } }),
  )
  await page.route(
    (url) =>
      new URL(url).pathname ===
      `/api/v1/environments/${environmentId}/servers/${serverId}/zones`,
    (route) =>
      route.fulfill({
        json: {
          items: [
            {
              id: 'opaque/zone.',
              name: 'opaque/zone.',
              kind: 'native',
              serial: 1,
            },
          ],
        },
      }),
  )
  await page.goto(
    `/environments/${environmentId}/zones?server=${encodeURIComponent(serverId)}&zone=${encodeURIComponent('opaque/zone.')}`,
  )
  await expect(
    page.getByRole('heading', { name: 'opaque/zone.' }),
  ).toBeVisible()
  await expect(page).toHaveTitle('DNS – Izena')
  const environmentSwitcher = page.getByRole('button', {
    name: /Environment.*Alpha/,
  })
  await expect(environmentSwitcher).toBeVisible()
  await environmentSwitcher.click()
  await page.getByRole('button', { name: /Beta/ }).click()
  await expect(page).toHaveURL(`/environments/${secondEnvironmentId}`)
  await expect(
    page.getByRole('heading', {
      name: 'No DNS connections configured',
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: /Environment.*Beta/ }),
  ).toBeVisible()
  await page.reload()
  await expect(
    page.getByRole('button', { name: /Environment.*Beta/ }),
  ).toBeVisible()
  expect(
    await page.evaluate(() =>
      localStorage.getItem('izena.selected-environment'),
    ),
  ).toBe(secondEnvironmentId)
})

test('keeps the authenticated header usable at the compact viewport width', async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 640 })
  await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        ...session,
      },
    }),
  )
  await page.route('**/api/v1/system/version', (route) =>
    route.fulfill({
      json: { version: 'test', commit: 'test', build_date: '' },
    }),
  )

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
