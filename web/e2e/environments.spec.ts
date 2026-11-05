import { expect, test } from '@playwright/test'
import {
  environmentId,
  mockApplicationReads,
  mockSystemCapabilities,
  problem,
  session,
} from './helpers/application'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test('keeps the verified browser session usable when the admin capability is unavailable', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.route('**/api/v1/system/capabilities', (route) =>
    route.fulfill({ status: 503, json: problem(503) }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({
      json: {
        items: [{ id: environmentId, name: 'Alpha', role: 'viewer' }],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )

  const failedCapability = page.waitForResponse(
    (response) =>
      response.url().endsWith('/api/v1/system/capabilities') &&
      response.status() === 503,
  )
  await page.goto('/environments')
  await failedCapability
  await expect(
    page.getByRole('heading', { name: 'Environments' }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Create environment' }),
  ).toHaveCount(0)
  await page.getByRole('button', { name: 'Open session menu' }).click()
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()
})

test('hides environment deletion from an administrator', async ({ page }) => {
  const environment = {
    id: environmentId,
    name: 'Alpha',
    role: 'admin',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        ...session,
      },
    }),
  )
  await page.route('**/api/v1/environments*', (route) =>
    route.fulfill({
      json: { items: [environment], total: 1, limit: 50, offset: 0 },
    }),
  )

  await page.goto('/environments')
  await expect(
    page.getByRole('heading', { name: 'Environments' }),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: 'Delete' })).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Edit', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Create environment' }),
  ).toHaveCount(0)
})

test('uses paged environment roles while the navigation catalog is unavailable', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.route('**/api/v1/environments?*', (route) => {
    const limit = Number(
      new URL(route.request().url()).searchParams.get('limit'),
    )
    if (limit === 100) return route.fulfill({ status: 503, json: problem(503) })
    return route.fulfill({
      json: {
        items: [
          {
            id: environmentId,
            name: 'Alpha',
            role: 'owner',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ],
        total: 1,
        limit,
        offset: 0,
      },
    })
  })
  await page.goto('/environments')
  const table = page.getByRole('table', { name: 'Environments' })
  await expect(table.getByText('owner', { exact: true })).toBeVisible()
  await expect(
    table.getByRole('button', { name: 'Edit', exact: true }),
  ).toBeVisible()
  await expect(
    table.getByRole('button', { name: 'Delete', exact: true }),
  ).toBeVisible()
})

test('labels environments reached through server or zone access', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: environmentId,
            name: 'Scoped environment',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ],
        total: 1,
      },
    }),
  )
  await page.goto('/environments')
  const row = page.getByRole('row').filter({ hasText: 'Scoped environment' })
  await expect(row.getByRole('cell', { name: 'Scoped access' })).toBeVisible()
  await expect(row.getByRole('button')).toHaveCount(0)
})

test('retains the first environment draft during a successful inventory refresh', async ({
  page,
}) => {
  await page.clock.install()
  await mockSystemCapabilities(page, true)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  let reads = 0
  let holdingRefresh = false
  let heldReads = 0
  let forbidden = false
  let releaseRefresh = () => {}
  const refresh = new Promise<void>((resolve) => {
    releaseRefresh = resolve
  })
  await page.route('**/api/v1/environments?*', async (route) => {
    reads += 1
    if (forbidden) return route.fulfill({ status: 403, json: problem(403) })
    if (holdingRefresh) {
      heldReads += 1
      await refresh
    }
    return route.fulfill({
      json: { items: [], total: 0, limit: 20, offset: 0 },
    })
  })

  const catalogReady = page.waitForResponse((response) => {
    const url = new URL(response.url())
    return (
      url.pathname === '/api/v1/environments' &&
      url.searchParams.get('limit') === '100'
    )
  })
  await page.goto('/environments')
  await catalogReady
  await page.getByRole('button', { name: 'Create environment' }).click()
  const sheet = page.getByRole('dialog', { name: 'Create environment' })
  const name = sheet.getByRole('textbox', { name: 'Name', exact: true })
  await name.fill('Draft environment')
  const refreshed = page.waitForResponse((response) => {
    const url = new URL(response.url())
    return (
      url.pathname === '/api/v1/environments' &&
      url.searchParams.get('limit') === '20'
    )
  })
  holdingRefresh = true
  await page.clock.fastForward(31_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect.poll(() => heldReads).toBeGreaterThan(0)
  try {
    await expect(name).toHaveValue('Draft environment')
  } finally {
    holdingRefresh = false
    releaseRefresh()
  }
  await (await refreshed).finished()
  await expect(
    page.getByRole('heading', {
      name: 'No environments configured',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(name).toHaveValue('Draft environment')

  const readsBeforeRejection = reads
  forbidden = true
  await page.clock.fastForward(31_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeRejection)
  await page.clock.runFor(2_000)
  await expect(sheet).not.toBeVisible()
})

test('locks the submitted environment draft and restores editing after rejection', async ({
  page,
}) => {
  await mockSystemCapabilities(page, true)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  let submitted: unknown
  let attempts = 0
  let release = () => {}
  const response = new Promise<void>((resolve) => {
    release = resolve
  })
  await page.route('**/api/v1/environments', async (route) => {
    if (route.request().method() !== 'POST') return route.fallback()
    submitted = route.request().postDataJSON()
    attempts += 1
    await response
    return route.fulfill({ status: 409, json: problem(409) })
  })

  await page.goto('/environments')
  await page
    .getByRole('button', { name: 'Create environment', exact: true })
    .click()
  const sheet = page.getByRole('dialog', { name: 'Create environment' })
  const name = sheet.getByRole('textbox', { name: 'Name', exact: true })
  await name.fill('Submitted name')
  await sheet
    .getByRole('button', { name: 'Create environment', exact: true })
    .click()
  try {
    await expect.poll(() => attempts).toBe(1)
    await expect(name).toBeDisabled()
    await expect(name).toHaveValue('Submitted name')
    expect(submitted).toEqual({ name: 'Submitted name' })
  } finally {
    release()
  }
  await expect(sheet.getByRole('alert')).toBeVisible()
  await expect(name).toBeEditable()
  await name.fill('Revised name')
  await sheet
    .getByRole('button', { name: 'Create environment', exact: true })
    .click()
  await expect.poll(() => attempts).toBe(2)
  expect(submitted).toEqual({ name: 'Revised name' })
})

test('paginates environment administration from the API total', async ({
  page,
}) => {
  const environments = Array.from({ length: 51 }, (_, index) => ({
    id: `${String(index + 1).padStart(8, '0')}-1111-4111-8111-111111111111`,
    name: `Environment ${index + 1}`,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }))
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: { ...session } }),
  )
  await page.route('**/api/v1/environments*', (route) => {
    const url = new URL(route.request().url())
    const search = (url.searchParams.get('search') ?? '').toLowerCase()
    const offset = Number(url.searchParams.get('offset') ?? 0)
    const limit = Number(url.searchParams.get('limit') ?? 50)
    const matching = search
      ? environments.filter((environment) =>
          environment.name.toLowerCase().includes(search),
        )
      : environments
    return route.fulfill({
      json: {
        items: matching.slice(offset, offset + limit),
        total: matching.length,
        limit,
        offset,
      },
    })
  })

  await page.goto('/environments')
  await expect(page.getByText('Showing 1–20 of 51')).toBeVisible()
  await page.getByRole('button', { name: 'Next' }).click()
  await expect(page.getByText('Showing 21–40 of 51')).toBeVisible()
  await page.getByRole('button', { name: 'Next' }).click()
  await expect(page.getByText('Environment 51')).toBeVisible()
  await expect(page.getByText('Showing 41–51 of 51')).toBeVisible()
  await page.getByRole('searchbox', { name: 'Search' }).fill('Environment 1')
  await expect(
    page
      .getByRole('table', { name: 'Environments' })
      .getByText('Environment 1', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Environment 51')).toHaveCount(0)
  await expect(page.getByText('Showing 1–11 of 11')).toBeVisible()
})

test('restores the filtered page after reload and browser Back', async ({
  page,
}) => {
  await mockSystemCapabilities(page, true)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.route('**/api/v1/environments?*', (route) => {
    const query = new URL(route.request().url()).searchParams
    const limit = Number(query.get('limit'))
    const offset = Number(query.get('offset'))
    const items = Array.from({ length: 25 }, (_, index) => ({
      id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
      name: `Review ${index + 1}`,
      role: 'owner',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }))
    return route.fulfill({
      json: {
        items: items.slice(offset, offset + limit),
        total: 25,
        limit,
        offset,
      },
    })
  })
  await page.goto('/environments?q=Review&page=2&pageSize=10')
  const table = page.getByRole('table', { name: 'Environments' })
  await expect(table.getByText('Review 11', { exact: true })).toBeVisible()
  await expect(page.getByLabel('Search', { exact: true })).toHaveValue('Review')
  await page.reload()
  await expect(table.getByText('Review 11', { exact: true })).toBeVisible()
  await page.getByRole('link', { name: 'Identities', exact: true }).click()
  await page.goBack()
  await expect(table.getByText('Review 11', { exact: true })).toBeVisible()
  await page.getByLabel('Search', { exact: true }).fill('Other')
  await expect(page).toHaveURL(/q=Other/)
  expect(new URL(page.url()).searchParams.has('page')).toBe(false)
})
