import { randomUUID } from 'node:crypto'
import { mockSystemCapabilities } from './helpers/application'
import { expect, test } from '@playwright/test'
import { expectBlockedBackNavigation } from './helpers/navigation'

// One-time credentials must not appear in browser traces or screenshots.
test.use({ trace: 'off', screenshot: 'off', video: 'off' })

test('keeps unavailable personal-token environments identifiable in the editor', async ({
  page,
}) => {
  const userId = randomUUID(),
    environmentId = randomUUID(),
    tokenId = randomUUID()
  const unavailable = [randomUUID(), randomUUID()]
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: userId,
        email: 'operator@example.test',
        display_name: 'Operator',
        csrf_token: 'csrf',
        identity_provider: 'local',
        password_change_required: false,
      },
    }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({
      json: {
        items: [{ id: environmentId, name: 'Current environment' }],
        total: 1,
      },
    }),
  )
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({
      json: [
        {
          id: tokenId,
          user_id: userId,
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
    }),
  )
  await page.goto('/tokens?q=Historical&state=active')
  await expect(page.getByLabel('Search tokens', { exact: true })).toHaveValue(
    'Historical',
  )
  await page.reload()
  await expect(page.getByLabel('Search tokens', { exact: true })).toHaveValue(
    'Historical',
  )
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
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
})

test('issues an explicit ceiling and retains the one-time secret through pending work and failures', async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ width: 375, height: 667 })
  const userId = randomUUID(),
    environmentId = randomUUID(),
    tokenId = randomUUID()
  const csrf = randomUUID()
  const token = randomUUID(),
    clientSecret = randomUUID()
  let issued = false,
    disabled = false,
    deleted = false,
    rejectDisable = true,
    rejectDelete = true,
    revoking = false
  let body: unknown
  let deleteStarted = false
  let releaseDelete = () => {}
  const deleteGate = new Promise<void>((resolve) => {
    releaseDelete = resolve
  })
  let releaseIssue = () => {}
  const issueGate = new Promise<void>((resolve) => {
    releaseIssue = resolve
  })
  const metadata = () => ({
    id: tokenId,
    user_id: userId,
    name: 'Daily report',
    created_at: '2026-01-01T00:00:00Z',
    status: revoking ? 'revoking' : disabled ? 'disabled' : 'active',
    disabled_at: revoking || disabled ? '2026-01-02T00:00:00Z' : null,
    grants: [{ environment_id: environmentId, role: 'viewer' }],
  })
  const unavailable = {
    type: 'about:blank',
    title: 'Unavailable',
    status: 503,
    detail: 'Operation unavailable',
    code: 'operation_unavailable',
    request_id: '',
    errors: [],
  }
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: userId,
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: csrf,
      },
    }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({
      json: {
        items: [{ id: environmentId, name: 'Alpha' }],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  await page.route('**/api/v1/environments/*/servers?*', (route) =>
    route.fulfill({ json: { items: [], total: 0, limit: 100, offset: 0 } }),
  )
  await page.route('**/api/v1/users/me/tokens', async (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({ json: issued && !deleted ? [metadata()] : [] })
    body = route.request().postDataJSON()
    await issueGate
    issued = true
    return route.fulfill({
      status: 201,
      json: {
        ...metadata(),
        token,
        client_id: tokenId,
        client_secret: clientSecret,
        token_endpoint: 'https://izena.example.test/dex/token',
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
    await deleteGate
    deleted = true
    return route.fulfill({ status: 204 })
  })
  await page.goto('/tokens?state=active')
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
  await dialog
    .getByRole('textbox', { name: 'Token name', exact: true })
    .fill('Daily report')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await page
    .getByRole('button', { name: 'Issue personal token', exact: true })
    .click()
  await expect(
    dialog.getByRole('textbox', { name: 'Token name', exact: true }),
  ).toHaveValue('Daily report')
  await expect(
    dialog.getByRole('button', { name: 'Issue token', exact: true }),
  ).toBeDisabled()
  await dialog
    .getByRole('combobox', { name: 'Environment', exact: true })
    .click()
  await page.getByRole('option', { name: 'Alpha', exact: true }).click()
  await dialog.getByRole('combobox', { name: 'Scope', exact: true }).click()
  await page
    .getByRole('option', { name: 'Selected zones', exact: true })
    .click()
  await expect(
    dialog.getByRole('button', { name: 'Issue token', exact: true }),
  ).toBeDisabled()
  await dialog.getByRole('combobox', { name: 'Scope', exact: true }).click()
  await page
    .getByRole('option', {
      name: 'Everything in this environment',
      exact: true,
    })
    .click()
  await dialog.getByRole('button', { name: 'Issue token', exact: true }).click()
  await expect(
    dialog.getByRole('button', { name: 'Cancel', exact: true }),
  ).toBeDisabled()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeVisible()
  releaseIssue()
  await expect(
    dialog.getByRole('heading', { name: 'Token issued', exact: true }),
  ).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
  await page.screenshot({
    path: testInfo.outputPath('token-issued-masked.png'),
    mask: [dialog.locator('pre')],
  })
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
    await page.evaluate(() =>
      Object.values(localStorage)
        .join('')
        .includes(document.querySelector('pre')?.textContent ?? 'missing'),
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
  await expect(tokenRow.getByRole('cell').nth(2)).toContainText('All zones')
  await tokenRow.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(
    dialog.getByRole('heading', { name: 'Edit Daily report', exact: true }),
  ).toBeVisible()
  await expect(
    dialog.getByRole('combobox', { name: 'Role', exact: true }),
  ).toContainText('Viewer')
  await expect(
    dialog.getByRole('combobox', { name: 'Scope', exact: true }),
  ).toContainText('Everything in this environment')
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
  await page.screenshot({
    path: testInfo.outputPath('personal-tokens-populated.png'),
  })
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
  releaseDelete()
  await expect(confirmation).not.toBeVisible()
  await expect(
    page.getByText('No personal token issued.', { exact: true }),
  ).toBeVisible()
})

test('offers a personal-token environment beyond the first hundred entries', async ({
  page,
}) => {
  const environmentId = randomUUID()
  const firstEnvironmentId = randomUUID()
  const userId = randomUUID()
  const inheritedTokenId = randomUUID()
  const explicitTokenId = randomUUID()
  const csrf = randomUUID()
  const offsets: number[] = []
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: userId,
        email: 'review@example.test',
        display_name: 'Review',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: csrf,
      },
    }),
  )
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
          user_id: userId,
          name: 'Inherited report',
          created_at: '2026-01-01T00:00:00Z',
          status: 'active',
          disabled_at: null,
          grants: [],
        },
        {
          id: explicitTokenId,
          user_id: userId,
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
    /Later environment.*All zones.*Environment 0.*All zones/s,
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

test('changing a token grant environment waits for its inventory before requesting zones', async ({
  page,
}) => {
  const userId = randomUUID(),
    firstEnvironment = randomUUID(),
    secondEnvironment = randomUUID()
  const firstServer = randomUUID(),
    secondServer = randomUUID()
  const firstZone = {
    role: 'owner',
    id: 'alpha.example.',
    name: 'alpha.example.',
    kind: 'native',
    rrsets: [],
  }
  const secondZone = {
    role: 'owner',
    id: 'beta.example.',
    name: 'beta.example.',
    kind: 'native',
    rrsets: [],
  }
  const additionalZone = {
    ...firstZone,
    id: 'later-alpha.test.',
    name: 'later-alpha.test.',
  }
  let releaseInventory = () => {}
  const inventoryGate = new Promise<void>((resolve) => {
    releaseInventory = resolve
  })
  let secondInventoryStarted = false
  const zoneReads: [string, string | null][] = []
  await page.route('**/api/v1/**', (route) => {
    const url = new URL(route.request().url()),
      path = url.pathname
    if (url.pathname === '/api/v1/system/capabilities')
      return route.fulfill({ json: { is_system_admin: false } })
    if (path === '/api/v1/session')
      return route.fulfill({
        json: {
          user_id: userId,
          email: 'operator@example.test',
          display_name: 'Operator',
          identity_provider: 'local',
          password_change_required: false,
          csrf_token: 'csrf',
        },
      })
    if (path === '/api/v1/environments')
      return route.fulfill({
        json: {
          items: [
            { id: firstEnvironment, name: 'Alpha' },
            { id: secondEnvironment, name: 'Beta' },
          ],
          total: 2,
        },
      })
    if (path === '/api/v1/users/me/tokens') return route.fulfill({ json: [] })
    if (path.endsWith('/servers')) {
      const second = path.includes(secondEnvironment)
      const respond = () =>
        route.fulfill({
          json: {
            items: [
              {
                role: 'owner',
                id: second ? secondServer : firstServer,
                name: second ? 'Beta DNS' : 'Alpha DNS',
                last_test_status: 'passed',
              },
            ],
            total: 1,
          },
        })
      if (second) {
        secondInventoryStarted = true
        return inventoryGate.then(respond)
      }
      return respond()
    }
    if (/\/servers\/[^/]+\/zones$/.test(path)) {
      const cursor = url.searchParams.get('cursor')
      zoneReads.push([path, cursor])
      if (path.includes(secondEnvironment))
        return route.fulfill({ json: { items: [secondZone] } })
      if (cursor === 'alpha-next')
        return route.fulfill({ json: { items: [additionalZone] } })
      return route.fulfill({
        json: { items: [firstZone], next_cursor: 'alpha-next' },
      })
    }
    return route.abort('blockedbyclient')
  })
  await page.goto('/tokens')
  await page
    .getByRole('button', { name: 'Issue personal token', exact: true })
    .click()
  const editor = page.getByRole('dialog')
  await editor
    .getByRole('combobox', { name: 'Environment', exact: true })
    .click()
  await page.getByRole('option', { name: 'Alpha', exact: true }).click()
  await editor.getByRole('combobox', { name: 'Scope', exact: true }).click()
  await page
    .getByRole('option', { name: 'Selected zones', exact: true })
    .click()
  const chooseZones = editor.getByRole('button', { name: /^Choose zones/ })
  await expect(chooseZones).toBeEnabled()
  await chooseZones.click()
  await expect(
    editor.getByRole('checkbox', { name: firstZone.name, exact: true }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await editor.getByRole('button', { name: 'Load more zones' }).click()
  await expect(
    editor.getByRole('button', { name: 'Load more zones' }),
  ).toHaveCount(0)
  await chooseZones.click()
  await expect(
    editor.getByRole('checkbox', { name: additionalZone.name }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await editor
    .getByRole('combobox', { name: 'Environment', exact: true })
    .click()
  await page.getByRole('option', { name: 'Beta', exact: true }).click()
  await expect.poll(() => secondInventoryStarted).toBe(true)
  await expect(chooseZones).toBeDisabled()
  expect(zoneReads.map(([path]) => path)).not.toContain(
    `/api/v1/environments/${secondEnvironment}/servers/${firstServer}/zones`,
  )
  releaseInventory()
  await expect(chooseZones).toBeEnabled()
  await chooseZones.click()
  await expect(
    editor.getByRole('checkbox', { name: secondZone.name, exact: true }),
  ).toBeVisible()
  await expect(
    editor.getByRole('checkbox', { name: firstZone.name, exact: true }),
  ).toHaveCount(0)
  expect(zoneReads).toEqual([
    [
      `/api/v1/environments/${firstEnvironment}/servers/${firstServer}/zones`,
      null,
    ],
    [
      `/api/v1/environments/${firstEnvironment}/servers/${firstServer}/zones`,
      'alpha-next',
    ],
    [
      `/api/v1/environments/${secondEnvironment}/servers/${secondServer}/zones`,
      null,
    ],
  ])
})

test('identifies personal-token zone targets for selected-zone access', async ({
  page,
}) => {
  const userId = randomUUID(),
    environmentId = randomUUID(),
    serverId = randomUUID(),
    tokenId = randomUUID()
  const zoneId = 'opaque/zone?one,two'
  const zoneName = 'report.example.test.'
  const serverName = 'Primary DNS'
  const zone = {
    role: 'viewer',
    id: zoneId,
    name: zoneName,
    kind: 'native',
    rrsets: [],
  }
  const prefix = `/api/v1/environments/${environmentId}`
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: userId,
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
      },
    }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({
      json: { items: [{ id: environmentId, name: 'Alpha' }], total: 1 },
    }),
  )
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({
      json: [
        {
          id: tokenId,
          user_id: userId,
          name: 'Scoped report',
          created_at: '2026-01-01T00:00:00Z',
          status: 'active',
          disabled_at: null,
          grants: [
            {
              environment_id: environmentId,
              server_id: serverId,
              zone_id: zoneId,
              role: 'viewer',
            },
          ],
        },
      ],
    }),
  )
  await page.route(`**${prefix}/servers/${serverId}`, (route) =>
    route.fulfill({ json: { id: serverId, name: serverName } }),
  )
  await page.route(
    `**${prefix}/servers/${serverId}/zones/${encodeURIComponent(zoneId)}/metadata`,
    (route) => route.fulfill({ json: zone }),
  )
  await page.goto('/tokens')
  const row = page.getByRole('row').filter({ hasText: 'Scoped report' })
  await expect(row.getByRole('cell').nth(2)).toHaveText(
    `Alpha · ${serverName} · ${zoneName}`,
  )
})

for (const scope of ['zone', 'server'] as const) {
  test(`keeps unavailable personal-token ${scope} targets identifiable in the editor`, async ({
    page,
  }) => {
    const userId = randomUUID(),
      environmentId = randomUUID(),
      serverId = randomUUID(),
      tokenId = randomUUID()
    const zoneId = 'opaque/zone?one,two'
    const secondServerId = scope === 'zone' ? serverId : randomUUID()
    const secondZoneId = 'second.example.'
    const grants = [
      { server_id: serverId, ...(scope === 'zone' ? { zone_id: zoneId } : {}) },
      {
        server_id: secondServerId,
        ...(scope === 'zone' ? { zone_id: secondZoneId } : {}),
      },
    ].map((target) => ({
      environment_id: environmentId,
      role: 'viewer',
      ...target,
    }))
    const token = {
      id: tokenId,
      user_id: userId,
      name: 'Scoped report',
      created_at: '2026-01-01T00:00:00Z',
      status: 'active',
      disabled_at: null,
      grants,
    }
    let saved: unknown
    await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
    await mockSystemCapabilities(page)
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: {
          user_id: userId,
          email: 'operator@example.test',
          display_name: 'Operator',
          identity_provider: 'local',
          password_change_required: false,
          csrf_token: 'csrf',
        },
      }),
    )
    await page.route('**/api/v1/environments?*', (route) =>
      route.fulfill({
        json: { items: [{ id: environmentId, name: 'Alpha' }], total: 1 },
      }),
    )
    await page.route('**/api/v1/users/me/tokens', (route) =>
      route.fulfill({
        json: [token],
      }),
    )
    await page.route(
      `**/api/v1/users/me/tokens/${tokenId}/grants`,
      async (route) => {
        saved = route.request().postDataJSON()
        await route.fulfill({ json: token })
      },
    )
    await page.route('**/api/v1/environments/*/servers?*', (route) =>
      scope === 'server'
        ? route.fulfill({
            status: 403,
            json: {
              type: 'about:blank',
              title: 'Forbidden',
              status: 403,
              code: 'forbidden',
              detail: 'Server access was revoked.',
              errors: [],
            },
          })
        : route.fulfill({
            json: {
              items: [
                {
                  role: 'viewer',
                  id: serverId,
                  name: 'Failed DNS',
                  last_test_status: 'failed',
                },
              ],
              total: 1,
            },
          }),
    )
    await page.goto('/tokens')
    await expect(
      page
        .getByRole('row')
        .filter({ hasText: 'Scoped report' })
        .getByRole('cell')
        .nth(2),
    ).toContainText(`Unavailable server · ${serverId}`)
    if (scope === 'zone')
      await expect(
        page
          .getByRole('row')
          .filter({ hasText: 'Scoped report' })
          .getByRole('cell')
          .nth(2),
      ).toContainText(zoneId)
    await page
      .getByRole('row')
      .filter({ hasText: 'Scoped report' })
      .getByRole('button', { name: 'Edit', exact: true })
      .click()
    const dialog = page.getByRole('dialog', {
      name: 'Edit Scoped report',
      exact: true,
    })
    await expect(
      dialog.getByRole('combobox', { name: 'Environment', exact: true }),
    ).toHaveCount(1)
    const selector = dialog.getByRole('button', {
      name: scope === 'zone' ? /^Choose zones/ : /^Choose servers/,
    })
    await selector.click()
    const retained =
      scope === 'zone'
        ? dialog
            .getByRole('group', {
              name: 'Failed DNS',
              exact: true,
            })
            .getByRole('checkbox', { name: zoneId, exact: true })
        : dialog.getByRole('checkbox', {
            name: `Unavailable server · ${serverId}`,
            exact: true,
          })
    await expect(retained).toBeChecked()
    const secondRetained =
      scope === 'zone'
        ? dialog
            .getByRole('group', {
              name: 'Failed DNS',
              exact: true,
            })
            .getByRole('checkbox', { name: secondZoneId, exact: true })
        : dialog.getByRole('checkbox', {
            name: `Unavailable server · ${secondServerId}`,
            exact: true,
          })
    await expect(secondRetained).toBeChecked()
    // Unavailable choices exist only while selected, so removal detaches the row.
    await retained.click()
    await expect(retained).toHaveCount(0)
    await expect(
      dialog.getByRole('button', { name: 'Save permissions', exact: true }),
    ).toBeEnabled()
    await secondRetained.click()
    await expect(
      dialog.getByRole('button', { name: 'Save permissions', exact: true }),
    ).toBeDisabled()
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(dialog).not.toBeVisible()
    await page
      .getByRole('row')
      .filter({ hasText: 'Scoped report' })
      .getByRole('button', { name: 'Edit', exact: true })
      .click()
    await selector.click()
    await expect(retained).toBeChecked()
    await expect(secondRetained).toBeChecked()
    await expect(
      dialog.getByRole('button', { name: 'Save permissions', exact: true }),
    ).toBeEnabled()
    await page.keyboard.press('Escape')
    await dialog
      .getByRole('button', { name: 'Save permissions', exact: true })
      .click()
    await expect(dialog).not.toBeVisible()
    expect(saved).toEqual({ grants })
  })
}
