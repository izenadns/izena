import { randomUUID } from 'node:crypto'
import { expect, test } from '@playwright/test'
import { expectBlockedBackNavigation } from './helpers/navigation'
import { mockApplicationReads, problem, session } from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

// One-time credentials must not appear in browser traces or screenshots.
test.use({ trace: 'off', screenshot: 'off', video: 'off' })

test.beforeEach(async ({ page }) => mockApplicationReads(page))

test('keeps unavailable personal-token environments identifiable in the editor', async ({
  page,
}) => {
  await page.clock.install()
  let available = true
  const environmentId = randomUUID(),
    tokenId = randomUUID()
  const unavailable = [randomUUID(), randomUUID()]
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Current environment' },
  ])
  await page.route('**/api/v1/users/me/tokens', (route) => {
    if (!available) return route.fulfill({ status: 503, json: problem(503) })
    return route.fulfill({
      json: [
        {
          id: tokenId,
          user_id: session.user_id,
          name: 'Historical access',
          created_at: '2026-01-01T00:00:00Z',
          status: 'active',
          disabled_at: null,
          grants: unavailable.map((environment_id) => ({
            environment_id,
            role: 'viewer',
          })),
        },
      ],
    })
  })
  await page.goto('/tokens?q=Historical&state=active')
  await page
    .getByRole('row')
    .filter({ hasText: 'Historical access' })
    .getByRole('button', { name: 'Edit', exact: true })
    .click()
  const dialog = page.getByRole('dialog', {
    name: 'Edit Historical access',
    exact: true,
  })
  const environments = dialog.getByRole('combobox', {
    name: 'Environment',
    exact: true,
  })
  await expect(environments.nth(0)).toContainText(
    `Unavailable environment · ${unavailable[0]}`,
  )
  await expect(environments.nth(1)).toContainText(
    `Unavailable environment · ${unavailable[1]}`,
  )
  await environments.nth(0).click()
  await page
    .getByRole('option', { name: 'Current environment', exact: true })
    .click()
  await expect(environments.nth(0)).toContainText('Current environment')
  await expect(environments.nth(1)).toContainText(
    `Unavailable environment · ${unavailable[1]}`,
  )
  await dialog
    .getByRole('button', { name: 'Add permission grant', exact: true })
    .click()
  await expect(
    dialog.getByRole('heading', { name: 'Grant 3', exact: true }),
  ).toBeVisible()
  const third = dialog.locator('section').filter({
    has: page.getByRole('heading', { name: 'Grant 3', exact: true }),
  })
  await third.getByRole('button', { name: 'Remove', exact: true }).click()
  await expect(
    dialog.getByRole('heading', { name: 'Grant 3', exact: true }),
  ).toHaveCount(0)
  await dialog
    .getByRole('checkbox', { name: 'Use all my current permissions' })
    .check()
  await expect(environments.nth(1)).not.toBeVisible()
  await dialog
    .getByRole('checkbox', { name: 'Use all my current permissions' })
    .uncheck()
  await expect(environments.nth(1)).toContainText(
    `Unavailable environment · ${unavailable[1]}`,
  )
  const save = dialog.getByRole('button', { name: 'Save permissions' })
  await expect(save).toBeEnabled()
  available = false
  await page.clock.fastForward(16_000)
  await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')))
  const refresh = dialog.getByRole('button', { name: 'Refresh tokens' })
  await expect(refresh).toBeVisible()
  await expect(save).toBeDisabled()
  available = true
  await refresh.click()
  await expect(save).toBeEnabled()
  await expect(environments.nth(0)).toContainText('Current environment')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
})

test('retains the one-time secret through pending work and failures', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 667 })
  const environmentId = randomUUID(),
    tokenId = randomUUID()
  const token = randomUUID(),
    clientSecret = randomUUID()
  let listUnavailable = true
  let issued = false,
    disabled = false,
    deleted = false,
    rejectDisable = true,
    rejectDelete = true,
    revoking = false
  let body: unknown
  let deleteStarted = false
  const deleteGate = Promise.withResolvers<void>()
  const issueGate = Promise.withResolvers<void>()
  const tokenFields = {
    id: tokenId,
    user_id: session.user_id,
    name: 'Daily report',
    created_at: '2026-01-01T00:00:00Z',
    grants: [{ environment_id: environmentId, role: 'viewer' }],
  }
  const metadata = () => ({
    ...tokenFields,
    status: revoking ? 'revoking' : disabled ? 'disabled' : 'active',
    disabled_at: revoking || disabled ? '2026-01-02T00:00:00Z' : null,
  })
  const unavailable = {
    ...problem(503),
    detail: 'Operation unavailable',
    code: 'operation_unavailable',
  }
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'viewer' },
  ])
  await page.route('**/api/v1/users/me/tokens', async (route) => {
    if (route.request().method() === 'GET') {
      if (listUnavailable)
        return route.fulfill({ status: 503, json: unavailable })
      return route.fulfill({ json: issued && !deleted ? [metadata()] : [] })
    }
    expect(route.request().method()).toBe('POST')
    body = route.request().postDataJSON()
    await issueGate.promise
    issued = true
    return route.fulfill({
      status: 201,
      json: {
        ...tokenFields,
        token,
        client_id: tokenId,
        client_secret: clientSecret,
        token_endpoint: 'https://dex.example.test/token',
      },
    })
  })
  await page.route(`**/api/v1/users/me/tokens/${tokenId}/disable`, (route) => {
    if (rejectDisable) return route.fulfill({ status: 503, json: unavailable })
    disabled = true
    return route.fulfill({ json: metadata() })
  })
  await page.route(`**/api/v1/users/me/tokens/${tokenId}`, async (route) => {
    if (rejectDelete) {
      revoking = true
      return route.fulfill({ status: 503, json: unavailable })
    }
    deleteStarted = true
    await deleteGate.promise
    deleted = true
    return route.fulfill({ status: 204 })
  })
  await page.goto('/tokens?state=active&q=Production&page=2&pageSize=10')
  await expect(
    page.getByText('Tokens could not be loaded.', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('No tokens', { exact: true })).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Issue personal token' }),
  ).toBeDisabled()
  listUnavailable = false
  await page.getByRole('button', { name: 'Refresh tokens' }).click()
  await page.getByRole('button', { name: 'Open session menu' }).click()
  await page
    .getByRole('button', { name: 'Personal tokens', exact: true })
    .click()
  await expect(page).toHaveURL(/\/tokens$/)
  await page
    .getByRole('button', { name: 'Issue personal token', exact: true })
    .click()
  const dialog = page.getByRole('dialog')
  await expect(
    dialog.getByRole('button', { name: 'Remove', exact: true }),
  ).toHaveCount(0)
  const name = dialog.getByLabel('Token name')
  const issue = dialog.getByRole('button', { name: 'Issue token', exact: true })
  await name.fill('Daily report')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await page
    .getByRole('button', { name: 'Issue personal token', exact: true })
    .click()
  await expect(name).toHaveValue('Daily report')
  await expect(issue).toBeDisabled()
  await dialog
    .getByRole('combobox', { name: 'Environment', exact: true })
    .click()
  await page.getByRole('option', { name: 'Alpha', exact: true }).click()
  await name.fill('   ')
  await expect(issue).toBeDisabled()
  await name.fill('Daily report')
  await issue.click()
  await expect(
    dialog.getByRole('button', { name: 'Cancel', exact: true }),
  ).toBeDisabled()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeVisible()
  listUnavailable = true
  issueGate.resolve()
  await expect(
    dialog.getByRole('heading', { name: 'Token issued', exact: true }),
  ).toBeVisible()
  const refresh = dialog.getByRole('button', { name: 'Refresh tokens' })
  await expect(refresh).toBeVisible()
  await expect(
    dialog.getByRole('button', { name: 'Disable this token' }),
  ).toBeDisabled()
  await expect(
    dialog.getByRole('button', { name: 'I stored it' }),
  ).toBeEnabled()
  listUnavailable = false
  await refresh.click()
  await expect(
    dialog.getByRole('button', { name: 'Disable this token' }),
  ).toBeEnabled()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
  expect(body).toEqual({
    name: 'Daily report',
    grants: [{ environment_id: environmentId, role: 'viewer' }],
  })
  // Boolean assertions avoid printing one-time values on failure.
  expect((await dialog.locator('pre').textContent())?.includes(token)).toBe(
    true,
  )
  expect(
    (await dialog.locator('pre').textContent())?.includes(clientSecret),
  ).toBe(true)
  await page.keyboard.press('Escape')
  await expect(dialog).toBeVisible()
  expect(
    await page.evaluate(
      (secrets) =>
        [localStorage, sessionStorage].some((storage) =>
          Object.values(storage).some((value) =>
            secrets.some((secret) => value.includes(secret)),
          ),
        ),
      [token, clientSecret],
    ),
  ).toBe(false)
  await dialog
    .getByRole('button', { name: 'Disable this token', exact: true })
    .click()
  await expect(
    dialog
      .getByRole('alert')
      .filter({ hasText: 'Token status could not be changed' }),
  ).toBeVisible()
  expect(
    (await dialog.locator('pre').textContent())?.includes(clientSecret),
  ).toBe(true)
  await expect(
    page.getByRole('heading', {
      name: 'Token update failed',
      includeHidden: true,
    }),
  ).toHaveCount(0)
  rejectDisable = false
  await dialog
    .getByRole('button', { name: 'Disable this token', exact: true })
    .click()
  await expect(
    dialog.getByRole('button', { name: 'Disabled', exact: true }),
  ).toBeDisabled()
  await dialog.getByRole('button', { name: 'I stored it', exact: true }).click()
  await expect(dialog).not.toBeVisible()
  await expect(page.locator('pre')).toHaveCount(0)
  await expect(
    page.getByRole('columnheader', { name: 'Role', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('columnheader', { name: 'Scope', exact: true }),
  ).toBeVisible()
  const tokenRow = page.getByRole('row').filter({ hasText: 'Daily report' })
  await expect(tokenRow.getByRole('cell').nth(1)).toHaveText(/viewer/i)
  await expect(tokenRow.getByRole('cell').nth(2)).toContainText('Alpha')
  await tokenRow.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(
    dialog.getByRole('heading', { name: 'Edit Daily report', exact: true }),
  ).toBeVisible()
  await expect(
    dialog.getByRole('combobox', { name: 'Role', exact: true }),
  ).toContainText('Viewer')
  await expect(
    dialog.getByRole('combobox', { name: 'Environment', exact: true }),
  ).toContainText('Alpha')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(dialog).not.toBeVisible()
  const headerBottom = await page
    .locator('thead')
    .evaluate((head) => head.getBoundingClientRect().bottom)
  const rowTop = await page
    .locator('tbody tr')
    .first()
    .evaluate((row) => row.getBoundingClientRect().top)
  expect(rowTop).toBeGreaterThanOrEqual(headerBottom)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  const confirmation = page.getByRole('dialog', {
    name: 'Delete Daily report?',
    exact: true,
  })
  await confirmation
    .getByRole('button', { name: 'Delete token', exact: true })
    .click()
  await expect(confirmation).toContainText('Deletion could not be confirmed')
  await expect(
    page.getByRole('heading', {
      name: 'Token update failed',
      includeHidden: true,
    }),
  ).toHaveCount(0)
  await page.keyboard.press('Escape')
  await expect(confirmation).not.toBeVisible()
  await expect(tokenRow.getByText('Revoking', { exact: true })).toBeVisible()
  await expect(
    tokenRow.getByRole('button', { name: /^(Edit|Enable|Disable)$/ }),
  ).toHaveCount(0)
  await tokenRow.getByRole('button', { name: 'Delete', exact: true }).click()
  rejectDelete = false
  await confirmation
    .getByRole('button', { name: 'Delete token', exact: true })
    .click()
  await expect.poll(() => deleteStarted).toBe(true)
  await expect(
    page.getByRole('button', {
      name: 'Issue personal token',
      exact: true,
      includeHidden: true,
    }),
  ).toBeDisabled()
  await expectBlockedBackNavigation(page)
  await expect(confirmation).toBeVisible()
  deleteGate.resolve()
  await expect(confirmation).not.toBeVisible()
  await expect(
    page.getByText('No personal tokens issued.', { exact: true }),
  ).toBeVisible()
})

test('keeps only the personal receipt while switching accounts', async ({
  page,
}) => {
  await page.clock.install()
  const next = { ...session, user_id: randomUUID(), csrf_token: randomUUID() }
  let changed = false
  let available = true
  let nextReads = 0
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: changed ? next : session }),
  )
  const list = Promise.withResolvers<void>()
  const tokenFields = {
    id: randomUUID(),
    user_id: session.user_id,
    name: 'Personal',
    grants: [],
    created_at: '2026-01-01T00:00:00Z',
  }
  const metadata = { ...tokenFields, status: 'active', disabled_at: null }
  const receipt = {
    token: randomUUID(),
    client_secret: randomUUID(),
    client_id: randomUUID(),
    token_endpoint: 'https://dex.example.test/token',
  }
  let issued = false
  await page.route('**/api/v1/users/me/tokens', async (route) => {
    if (route.request().method() === 'GET') {
      if (!available) return route.fulfill({ status: 503, json: problem(503) })
      if (changed) nextReads++
      if (issued) await list.promise
      return route.fulfill({ json: issued && !changed ? [metadata] : [] })
    }
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({
      name: 'Personal',
      grants: [],
    })
    issued = true
    return route.fulfill({
      status: 201,
      json: { ...tokenFields, ...receipt },
    })
  })
  await page.goto('/tokens')
  await page.getByRole('button', { name: 'Issue personal token' }).click()
  const sheet = page.getByRole('dialog')
  const name = sheet.getByLabel('Token name')
  const issue = sheet.getByRole('button', { name: 'Issue token', exact: true })
  await sheet.getByLabel('Use all my current permissions').check()
  await name.fill('   ')
  await expect(issue).toBeDisabled()
  await name.fill('Personal')
  await expect(issue).toBeEnabled()
  available = false
  await page.clock.fastForward(16_000)
  await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')))
  const refresh = sheet.getByRole('button', { name: 'Refresh tokens' })
  await expect(refresh).toBeVisible()
  await expect(issue).toBeDisabled()
  available = true
  await refresh.click()
  await expect(name).toHaveValue('Personal')
  const disable = sheet.getByRole('button', { name: 'Disable this token' })
  try {
    await issue.click()
    await expect(sheet.locator('pre')).toBeVisible()
    const displayed = await sheet.locator('pre').textContent()
    expect(
      Object.values(receipt).every((value) => displayed?.includes(value)),
    ).toBe(true)
    await expect(
      sheet.getByRole('button', { name: 'I stored it' }),
    ).toBeEnabled()
    await expect(disable).toBeDisabled()
  } finally {
    list.resolve()
  }
  await expect(disable).toBeEnabled()
  const originalToken = page
    .locator('table')
    .getByText(metadata.name, { exact: true })
  await expect(originalToken).toBeVisible()
  changed = true
  await page.clock.fastForward(31_000)
  await expect(
    sheet.getByRole('alert').filter({ hasText: /Your session changed/ }),
  ).toBeVisible()
  await expect(originalToken).toHaveCount(0)
  await expect(disable).toBeDisabled()
  expect(nextReads).toBe(0)
  const reloaded = page.waitForEvent('load')
  await sheet.getByRole('button', { name: 'I stored it' }).click()
  await reloaded
  await expect(page.getByText('No personal tokens issued.')).toBeVisible()
  await expect(page.locator('pre')).toHaveCount(0)
  expect(nextReads).toBeGreaterThan(0)
})

test('offers a personal-token environment beyond the first hundred entries', async ({
  page,
}) => {
  const environmentId = randomUUID()
  const firstEnvironmentId = randomUUID()
  const inheritedTokenId = randomUUID()
  const explicitTokenId = randomUUID()
  const offsets: number[] = []
  await page.route('**/api/v1/environments?*', (route) => {
    const offset = Number(
      new URL(route.request().url()).searchParams.get('offset'),
    )
    offsets.push(offset)
    return route.fulfill({
      json: {
        items:
          offset === 0
            ? Array.from({ length: 100 }, (_, index) => ({
                id: index === 0 ? firstEnvironmentId : `environment-${index}`,
                name: `Environment ${index}`,
              }))
            : [{ id: environmentId, name: 'Later environment' }],
        total: 101,
        limit: 100,
        offset,
      },
    })
  })
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({
      json: [
        {
          id: inheritedTokenId,
          user_id: session.user_id,
          name: 'Inherited report',
          created_at: '2026-01-01T00:00:00Z',
          status: 'active',
          disabled_at: null,
          grants: [],
        },
        {
          id: explicitTokenId,
          user_id: session.user_id,
          name: 'Multi-environment report',
          created_at: '2026-01-01T00:00:00Z',
          status: 'active',
          disabled_at: null,
          grants: [
            { environment_id: environmentId, role: 'viewer' },
            { environment_id: firstEnvironmentId, role: 'operator' },
          ],
        },
      ],
    }),
  )
  await page.goto('/tokens')
  const inherited = page
    .getByRole('row')
    .filter({ hasText: 'Inherited report' })
  await expect(inherited.getByRole('cell').nth(1)).toHaveText('Inherited')
  await expect(inherited.getByRole('cell').nth(2)).toHaveText(
    'All current access',
  )
  const explicit = page
    .getByRole('row')
    .filter({ hasText: 'Multi-environment report' })
  await expect(explicit.getByRole('cell').nth(1)).toHaveText(
    /viewer.*operator/is,
  )
  await expect(explicit.getByRole('cell').nth(2)).toHaveText(
    /Later environment.*Environment 0/s,
  )
  await page
    .getByRole('button', { name: 'Issue personal token', exact: true })
    .click()
  await page.getByRole('combobox', { name: 'Environment', exact: true }).click()
  await expect(
    page.getByRole('option', { name: 'Later environment', exact: true }),
  ).toBeVisible()
  expect(offsets).toEqual([0, 100])
})

test('replaces personal-token permissions and can return to inherited access', async ({
  page,
}) => {
  const environmentId = randomUUID()
  const tokenId = randomUUID()
  const token = {
    id: tokenId,
    user_id: session.user_id,
    name: 'Scoped report',
    created_at: '2026-01-01T00:00:00Z',
    status: 'active',
    disabled_at: null,
    grants: [{ environment_id: environmentId, role: 'viewer' }],
  }
  await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: [token] }),
  )
  const writes: unknown[] = []
  await page.route(
    `**/api/v1/users/me/tokens/${tokenId}/grants`,
    async (route) => {
      expect(route.request().method()).toBe('PUT')
      const body = route.request().postDataJSON()
      writes.push(body)
      token.grants = body.grants
      await route.fulfill({ json: token })
    },
  )
  await page.goto('/tokens')
  const row = page.getByRole('row').filter({ hasText: token.name })
  const edit = row.getByRole('button', { name: 'Edit', exact: true })
  const dialog = page.getByRole('dialog', {
    name: 'Edit Scoped report',
    exact: true,
  })
  const save = dialog.getByRole('button', { name: 'Save permissions' })
  await edit.click()
  await dialog.getByRole('combobox', { name: 'Role', exact: true }).click()
  await page.getByRole('option', { name: 'Operator' }).click()
  await save.click()
  await expect(dialog).toBeHidden()
  await expect(row).toContainText(/operator/i)
  await edit.click()
  await dialog
    .getByRole('checkbox', { name: 'Use all my current permissions' })
    .check()
  await save.click()
  await expect(dialog).toBeHidden()
  await expect(row).toContainText('All current access')
  expect(writes).toEqual([
    { grants: [{ environment_id: environmentId, role: 'operator' }] },
    { grants: [] },
  ])
})
