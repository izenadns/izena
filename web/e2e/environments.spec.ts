import { expect, test } from '@playwright/test'
import {
  applicationName,
  environmentId,
  mockApplicationReads,
  mockSystemCapabilities,
  problem,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test('keeps the verified browser session usable when the admin capability is unavailable', async ({
  page,
}) => {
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
    page.getByRole('heading', { name: 'Environments', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Create environment' }),
  ).toHaveCount(0)
  await page.getByRole('button', { name: 'Open session menu' }).click()
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()
})

for (const read of ['refresh', 'search']) {
  test(`withdraws deletion after an owner demotion during a slow ${read}`, async ({
    page,
  }) => {
    await page.clock.install()
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: read === 'search' ? 'admin' : 'owner',
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.goto('/environments')
    const row = page.getByRole('row').filter({ hasText: 'Alpha' })
    const remove = row.getByRole('button', { name: 'Delete', exact: true })
    await expect(row.getByText(environment.role, { exact: true })).toBeVisible()

    // A search can see a temporary promotion between equal catalog polls.
    environment.role = 'owner'
    const delayed = Promise.withResolvers<void>()
    const paged = /\/environments\?.*limit=20\b/
    const owner = { ...environment }
    await page.route(
      paged,
      async (route) => {
        await delayed.promise
        await route.fulfill({
          json: { items: [owner], total: 1, limit: 20, offset: 0 },
        })
      },
      { times: 1 },
    )
    const started = page.waitForRequest(paged)
    if (read === 'refresh') {
      await remove.click()
      await expect(
        page.getByRole('button', { name: 'Delete environment' }),
      ).toBeEnabled()
      await page.clock.fastForward(31_000)
      await page.evaluate(() => {
        window.dispatchEvent(new Event('offline'))
        window.dispatchEvent(new Event('online'))
      })
    } else {
      await page.getByRole('searchbox', { name: 'Search' }).fill('Alpha')
      await page.clock.runFor(500)
    }
    await started
    environment.role = 'admin'
    const demoted = page.waitForResponse(/\/environments\?.*limit=100\b/)
    await page.clock.fastForward(31_000)
    await (await demoted).finished()
    delayed.resolve()

    await expect(page.getByRole('dialog')).not.toBeVisible()
    await expect(row.getByText('admin', { exact: true })).toBeVisible()
    await expect(remove).toHaveCount(0)
    await expect(
      row.getByRole('button', { name: 'Edit', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Create environment' }),
    ).toHaveCount(0)
  })
}

test('keeps an unconfirmed deletion on its own dialog after the row disappears', async ({
  page,
}) => {
  const items = [
    { id: environmentId, name: 'Alpha', role: 'owner' },
    {
      id: '22222222-2222-4222-8222-222222222222',
      name: 'Alpha',
      role: 'owner',
    },
  ]
  await mockEnvironmentCatalog(page, items)
  let attempts = 0
  await page.route(`**/api/v1/environments/${environmentId}`, (route) => {
    if (route.request().method() !== 'DELETE') return route.fallback()
    attempts++
    items.shift()
    return route.fulfill({
      status: 503,
      json: {
        ...problem(503, 'Check access before retrying.'),
        code: 'authorization_write_unconfirmed',
      },
    })
  })

  await page.goto('/environments')
  const remove = (name: string) =>
    page
      .getByRole('row')
      .filter({ hasText: name })
      .getByRole('button', { name: 'Delete' })
  await remove(environmentId).click()
  const dialog = page.getByRole('dialog', {
    name: `Delete Alpha · ${environmentId}?`,
  })
  const confirm = dialog.getByRole('button', { name: 'Delete environment' })
  await confirm.click()
  await expect(dialog.getByRole('alert')).toContainText(
    'Access change unconfirmed',
  )
  await expect(confirm).toBeDisabled()
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await remove('Alpha').click()
  const next = page.getByRole('dialog', { name: 'Delete Alpha?' })
  await expect(
    next.getByRole('button', { name: 'Delete environment' }),
  ).toBeEnabled()
  await expect(next.getByRole('alert')).toHaveCount(0)
  expect(attempts).toBe(1)
})

test('uses paged environment roles while the navigation catalog is unavailable', async ({
  page,
}) => {
  const items = Array.from({ length: 21 }, (_, index) => ({
    id: `${String(index + 1).padStart(8, '0')}-1111-4111-8111-111111111111`,
    name: index % 20 === 0 ? 'Alpha' : `Unit ${index}`,
    role: 'owner',
  }))
  await mockEnvironmentCatalog(page, items)
  await page.route(/\/environments\?.*limit=100\b/, (route) =>
    route.fulfill({ status: 503, json: problem(503) }),
  )
  await page.goto('/environments')
  const table = page.getByRole('table', { name: 'Environments' })
  const row = table.getByRole('row').filter({ hasText: 'Alpha' })
  await expect(row.getByText('owner', { exact: true })).toBeVisible()
  await expect(
    row.getByRole('button', { name: 'Edit', exact: true }),
  ).toBeVisible()
  await row.getByRole('button', { name: 'Delete', exact: true }).click()
  await expect(page.getByRole('dialog')).toContainText(items[0]!.id)
})

test('labels environments reached through scoped access', async ({ page }) => {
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
  await mockEnvironmentCatalog(page, [])
  const paged = /\/environments\?.*limit=20\b/
  const catalogReady = page.waitForResponse(/\/environments\?.*limit=100\b/)
  await page.goto('/environments')
  await (await catalogReady).finished()
  const heading = page.getByRole('heading', {
    name: 'No environments configured',
    includeHidden: true,
  })
  await expect(heading).toBeVisible()
  await page.getByRole('button', { name: 'Create environment' }).click()
  const sheet = page.getByRole('dialog', { name: 'Create environment' })
  const name = sheet.getByRole('textbox', { name: 'Name', exact: true })
  await name.fill('Draft environment')

  // Hold just the page requested by the next catalog poll.
  const gate = Promise.withResolvers<void>()
  await page.route(
    paged,
    async (route) => {
      await gate.promise
      return route.fallback()
    },
    { times: 1 },
  )
  const started = page.waitForRequest(paged)
  const refreshed = page.waitForResponse(paged)
  await page.clock.fastForward(31_000)
  try {
    await started
    await expect(name).toHaveValue('Draft environment')
  } finally {
    gate.resolve()
  }
  await (await refreshed).finished()
  await expect(heading).toBeVisible()
  await expect(name).toHaveValue('Draft environment')

  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({ status: 403, json: problem(403) }),
  )
  const denied = page.waitForResponse(paged)
  await page.clock.fastForward(31_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await denied
  await expect(sheet).not.toBeVisible()
})

test('allows correction after rejection but stops after a lost create response', async ({
  page,
}) => {
  await mockSystemCapabilities(page, true)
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
    if (attempts === 1)
      return route.fulfill({ status: 409, json: problem(409) })
    return route.abort('failed')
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
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({ status: 503, json: problem(503) }),
  )
  await name.fill('Revised name')
  await sheet
    .getByRole('button', { name: 'Create environment', exact: true })
    .click()
  await expect.poll(() => attempts).toBe(2)
  expect(submitted).toEqual({ name: 'Revised name' })
  await expect(sheet.getByRole('alert')).toContainText(
    'Check the environment list',
  )
  await expect(name).toHaveValue('Revised name')
  await expect(
    sheet.getByRole('button', { name: 'Create environment', exact: true }),
  ).toBeDisabled()
  await name.press('Enter')
  await sheet.getByRole('button', { name: 'Cancel' }).click()
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Revised name', role: 'owner' },
  ])
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(
    page
      .getByRole('row')
      .filter({ hasText: 'Revised name' })
      .getByRole('button', { name: 'Delete' }),
  ).toBeVisible()
  expect(attempts).toBe(2)
})

test('paginates environment administration from the API total', async ({
  page,
}) => {
  await page.clock.install()
  const environments = Array.from({ length: 52 }, (_, index) => ({
    id: `${String(index + 1).padStart(8, '0')}-1111-4111-8111-111111111111`,
    name: `Environment ${index + 1}`,
    role: 'owner',
  }))
  await page.addInitScript(
    ({ slug, id }) => localStorage.setItem(`${slug}.selected-environment`, id),
    { slug: applicationName.toLowerCase(), id: environments[51]!.id },
  )
  await mockEnvironmentCatalog(page, environments)

  await page.goto('/environments')
  await expect(page.getByText('Showing 1–20 of 52')).toBeVisible()
  const edit = page
    .getByRole('row')
    .filter({ hasText: 'Environment 20' })
    .getByRole('button', { name: 'Edit' })
  await edit.press('Enter')
  await expect(
    page.getByRole('dialog', { name: 'Edit environment' }),
  ).toBeVisible()
  // Only an off-page row changes in the shell poll.
  environments.pop()
  await page.clock.fastForward(31_000)
  await expect(page.getByText('Showing 1–20 of 51')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(edit).toBeFocused()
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
