import { randomUUID } from 'node:crypto'
import { test, expect } from '@playwright/test'
import { mockApplicationReads, session } from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test('changing a token grant environment waits for its inventory before requesting zones', async ({
  page,
}) => {
  const firstEnvironment = randomUUID(),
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
  await mockEnvironmentCatalog(page, [
    { id: firstEnvironment, name: 'Alpha' },
    { id: secondEnvironment, name: 'Beta' },
  ])
  const zoneReads: [string, string | null][] = []
  await page.route('**/api/v1/**', (route) => {
    const url = new URL(route.request().url()),
      path = url.pathname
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
    return route.fallback()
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
  await editor.getByLabel('Token name').fill('Daily report')
  const issue = editor.getByRole('button', { name: 'Issue token', exact: true })
  const scope = editor.getByRole('combobox', { name: 'Scope', exact: true })
  await expect(scope).toContainText('Everything in this environment')
  await scope.click()
  await page
    .getByRole('option', { name: 'Selected zones', exact: true })
    .click()
  await expect(issue).toBeDisabled()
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
  const environmentId = randomUUID(),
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
  await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({
      json: [
        {
          id: tokenId,
          user_id: session.user_id,
          name: 'Scoped report',
          created_at: '2026-01-01T00:00:00Z',
          status: 'active',
          disabled_at: null,
          grants: [
            {
              environment_id: environmentId,
              parent: { kind: 'dns.server', id: serverId },
              item_id: zoneId,
              role: 'viewer',
            },
            { environment_id: environmentId, role: 'operator' },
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
  await expect(row.getByRole('cell').nth(2).getByRole('listitem')).toHaveText([
    `Alpha · ${serverName} · ${zoneName}`,
    'Alpha · All zones',
  ])
})

for (const scope of ['zone', 'server'] as const) {
  test(`keeps unavailable personal-token ${scope} targets identifiable in the editor`, async ({
    page,
  }) => {
    const environmentId = randomUUID(),
      serverId = randomUUID(),
      tokenId = randomUUID()
    const zoneId = 'opaque/zone?one,two'
    const secondServerId = scope === 'zone' ? serverId : randomUUID()
    const secondZoneId = 'second.example.'
    const grants = [
      {
        parent: { kind: 'dns.server', id: serverId },
        ...(scope === 'zone' ? { item_id: zoneId } : {}),
      },
      {
        parent: { kind: 'dns.server', id: secondServerId },
        ...(scope === 'zone' ? { item_id: secondZoneId } : {}),
      },
    ].map((target) => ({
      environment_id: environmentId,
      role: 'viewer',
      ...target,
    }))
    const token = {
      id: tokenId,
      user_id: session.user_id,
      name: 'Scoped report',
      created_at: '2026-01-01T00:00:00Z',
      status: 'active',
      disabled_at: null,
      grants,
    }
    await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])
    await page.route('**/api/v1/users/me/tokens', (route) =>
      route.fulfill({
        json: [token],
      }),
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
    await page
      .getByRole('row')
      .filter({ hasText: 'Scoped report' })
      .getByRole('button', { name: 'Edit', exact: true })
      .click()
    const dialog = page.getByRole('dialog', {
      name: 'Edit Scoped report',
      exact: true,
    })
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
    await expect(secondRetained).toBeChecked()
  })
}
