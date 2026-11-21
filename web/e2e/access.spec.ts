import { expect, test, type Page } from '@playwright/test'
import { mockSystemCapabilities } from './helpers/application'

import { mockEnvironmentCatalog } from './helpers/environment-catalog'

const environmentId = '11111111-1111-4111-8111-111111111111'
const firstServer = '22222222-2222-4222-8222-222222222222'
const secondServer = '33333333-3333-4333-8333-333333333333'
const principal = '44444444-4444-4444-8444-444444444444'
const prefix = `/api/v1/environments/${environmentId}`
const zoneId = 'opaque/zone?one,two'
const principalLabel = 'Automation · automation@example.test'

async function openGrant(page: Page) {
  await page.goto(`/environments/${environmentId}/access`)
  await page.getByRole('button', { name: 'Grant access', exact: true }).click()
  return page.getByRole('dialog')
}
async function selectPrincipal(page: Page) {
  await page.getByRole('combobox', { name: 'Principal', exact: true }).click()
  await page.getByRole('option', { name: principalLabel, exact: true }).click()
}
async function selectZoneScope(page: Page) {
  await page.getByRole('combobox', { name: 'Zone scope', exact: true }).click()
  await page
    .getByRole('option', { name: 'Selected zones', exact: true })
    .click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: /^Choose zones/ })
    .click()
}

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page, true)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'admin@example.test',
        display_name: 'Admin',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
        password_policy: { min_length: 12, max_length: 72 },
      },
    }),
  )
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [firstServer, secondServer].map((id, index) => ({
          role: 'viewer',
          id,
          environment_id: environmentId,
          name: index ? 'Second DNS' : 'First DNS',
          provider: 'powerdns-authoritative',
          provider_name: 'PowerDNS Authoritative',
          settings: {
            base_url: 'https://dns.example.test',
            server_id: 'localhost',
          },
          credential_configured: true,
          configured_fields: ['base_url', 'server_id', 'api_key'],
          last_test_status: 'passed',
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        })),
        total: 2,
        limit: 100,
        offset: 0,
      },
    }),
  )
  for (const server of [firstServer, secondServer]) {
    await page.route(`**${prefix}/servers/${server}/zones`, (route) =>
      route.fulfill({
        json: {
          items: [
            {
              role: 'viewer',
              id: zoneId,
              name: 'same.example.',
              kind: 'native',
              serial: 1,
              rrsets: [],
            },
          ],
        },
      }),
    )
  }
  await page.route(`**${prefix}/grantable-identities?*`, (route) =>
    route.fulfill({
      json: {
        items: [
          {
            principal_kind: 'user',
            principal_id: principal,
            name: 'Automation',
            email: 'automation@example.test',
            status: 'active',
          },
        ],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  await page.route(`**${prefix}/grants`, (route) => route.fulfill({ json: [] }))
})

test('loads additional zone choices without clearing the selected grant targets', async ({
  page,
}) => {
  const inventoryPath = `${prefix}/servers/${firstServer}/zones`
  const requests: (string | null)[] = []
  await page.route(
    (url) => url.pathname === inventoryPath,
    (route) => {
      const cursor = new URL(route.request().url()).searchParams.get('cursor')
      requests.push(cursor)
      if (cursor === 'more') {
        return route.fulfill({
          json: {
            items: [
              {
                id: 'next.test.',
                name: 'next.test.',
                kind: 'native',
                rrsets: [],
              },
            ],
          },
        })
      }
      return route.fulfill({
        json: {
          items: [
            { id: zoneId, name: 'first.test.', kind: 'native', rrsets: [] },
          ],
          next_cursor: 'more',
        },
      })
    },
  )

  const sheet = await openGrant(page)
  await selectZoneScope(page)
  const choose = sheet.getByRole('button', { name: /^Choose zones/ })
  await sheet.getByRole('checkbox', { name: 'first.test.' }).check()
  await choose.click()
  expect(requests).toEqual([null])
  await sheet.getByRole('button', { name: 'Load more zones' }).click()
  await expect(
    sheet.getByRole('button', { name: 'Load more zones' }),
  ).toHaveCount(0)
  await choose.click()
  await expect(
    sheet.getByRole('checkbox', { name: 'first.test.' }),
  ).toBeChecked()
  await expect(
    sheet.getByRole('checkbox', { name: 'next.test.' }),
  ).toBeVisible()
  expect(requests).toEqual([null, 'more'])
})

test('opens the role guide from the grants table and returns keyboard focus', async ({
  page,
}) => {
  await page.goto(`/environments/${environmentId}/access?tab=role-model`)
  await expect(page.getByRole('tablist')).toHaveCount(0)
  await expect(page.getByText('No grants', { exact: true })).toBeVisible()
  const guide = page
    .getByRole('columnheader', { name: /^Role/ })
    .getByRole('button', { name: 'About grant roles' })
  await guide.focus()
  await guide.press('Enter')
  const dialog = page.getByRole('dialog', { name: 'Grant roles' })
  await expect(dialog).toBeVisible()
  for (const role of ['owner', 'admin', 'operator', 'viewer']) {
    await expect(dialog.getByText(role, { exact: true })).toBeVisible()
  }
  await expect(
    dialog.getByText('Environment-wide', { exact: true }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(guide).toBeFocused()
})

test('distinguishes identical profile claims when assigning access', async ({
  page,
}) => {
  const other = '55555555-5555-4555-8555-555555555555'
  const grants = [
    {
      principal_kind: 'user',
      principal_id: principal,
      principal_name: 'Zeta person',
      principal_email: 'zeta@example.test',
      role: 'viewer',
      scope: 'all_zones',
      zone_targets: [],
    },
    {
      principal_kind: 'group',
      principal_id: '66666666-6666-4666-8666-666666666666',
      principal_name: 'Alpha team',
      role: 'viewer',
      scope: 'all_zones',
      zone_targets: [],
    },
    {
      principal_kind: 'service_account',
      principal_id: '77777777-7777-4777-8777-777777777777',
      principal_name: 'Beta automation',
      role: 'viewer',
      scope: 'all_zones',
      zone_targets: [],
    },
  ]
  await page.route(`**${prefix}/grantable-identities?*`, (route) =>
    route.fulfill({
      json: {
        items: [principal, other].map((id) => ({
          principal_kind: 'user',
          principal_id: id,
          name: 'Same profile',
          email: 'shared@example.test',
          status: 'active',
        })),
        total: 2,
        limit: 100,
        offset: 0,
      },
    }),
  )
  let body: Record<string, unknown> | undefined
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({ json: grants })
    body = route.request().postDataJSON()
    return route.fulfill({ status: 201, json: body })
  })
  await page.goto(`/environments/${environmentId}/access`)
  await expect(
    page.getByText('zeta@example.test', { exact: true }),
  ).toBeVisible()
  for (const { column, cell, ascending, descending } of [
    {
      column: 'Principal',
      cell: 0,
      ascending: 'Alpha team',
      descending: 'Zeta person',
    },
    { column: 'Kind', cell: 1, ascending: 'Group', descending: 'User' },
  ]) {
    const heading = page.getByRole('columnheader', {
      name: column,
      exact: true,
    })
    const firstCell = page
      .getByRole('table')
      .locator('tbody tr')
      .first()
      .getByRole('cell')
      .nth(cell)
    await heading.getByRole('button', { name: column, exact: true }).click()
    await expect(heading).toHaveAttribute('aria-sort', 'ascending')
    await expect(firstCell).toContainText(ascending)
    await heading.getByRole('button', { name: column, exact: true }).click()
    await expect(heading).toHaveAttribute('aria-sort', 'descending')
    await expect(firstCell).toContainText(descending)
  }
  await page
    .getByRole('combobox', { name: 'Principal type', exact: true })
    .click()
  await expect(page.getByRole('option')).toHaveCount(4)
  for (const label of ['All', 'Users', 'Groups', 'Service accounts'])
    await expect(
      page.getByRole('option', { name: label, exact: true }),
    ).toBeVisible()
  await page.getByRole('option', { name: 'All', exact: true }).click()
  await page.getByRole('button', { name: 'Grant access', exact: true }).click()
  const sheet = page.getByRole('dialog')
  await page.getByRole('combobox', { name: 'Principal', exact: true }).click()
  await expect(
    page.getByRole('option', {
      name: `Same profile · shared@example.test · ${principal}`,
      exact: true,
    }),
  ).toBeVisible()
  await page
    .getByRole('option', {
      name: `Same profile · shared@example.test · ${other}`,
      exact: true,
    })
    .click()
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(body?.principal_id).toBe(other)
})

test('owner selects exact zone pairs, retains errors and removes a selected target', async ({
  page,
}) => {
  let fail = true
  let body: Record<string, unknown> | undefined
  let grants: unknown[] = []
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({ json: grants })
    body = route.request().postDataJSON()
    if (fail)
      return route.fulfill({
        status: 503,
        json: {
          type: 'about:blank',
          title: 'Unavailable',
          status: 503,
          detail: 'Authorization is temporarily unavailable.',
          code: 'unavailable',
          request_id: '',
          errors: [],
        },
      })
    grants = [{ ...body, principal_name: 'Automation' }]
    return route.fulfill({ status: 201, json: grants[0] })
  })
  const sheet = await openGrant(page)
  await selectPrincipal(page)
  await selectZoneScope(page)
  await expect(
    sheet.getByText('Previously selected zone', { exact: true }),
  ).toHaveCount(0)
  const first = sheet
    .getByRole('group', { name: 'First DNS', exact: true })
    .getByRole('checkbox', { name: 'same.example.' })
  const second = sheet
    .getByRole('group', { name: 'Second DNS', exact: true })
    .getByRole('checkbox', { name: 'same.example.' })
  await first.check()
  await second.check()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(
    sheet.getByText('Authorization is temporarily unavailable.'),
  ).toBeVisible()
  expect(body).toEqual({
    principal_kind: 'user',
    principal_id: principal,
    role: 'viewer',
    scope: 'selected_zones',
    zone_targets: [
      { server_id: firstServer, zone_id: zoneId },
      { server_id: secondServer, zone_id: zoneId },
    ],
  })
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await expect(second).toBeChecked()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  fail = false
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  await expect(
    page.getByText('2 selected zones', { exact: true }),
  ).toBeVisible()
  let editBody: Record<string, unknown> | undefined
  await page.route(`**${prefix}/grants/user/${principal}/viewer`, (route) => {
    editBody = route.request().postDataJSON()
    const grant = { ...(grants[0] as object), ...editBody }
    grants = [grant]
    return route.fulfill({ json: grant })
  })
  await page.getByRole('button', { name: 'Edit zones', exact: true }).click()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await first.uncheck()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await sheet.getByRole('button', { name: 'Save zones', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(editBody).toEqual({
    role: 'viewer',
    scope: 'selected_zones',
    zone_targets: [{ server_id: secondServer, zone_id: zoneId }],
  })
})

test('does not submit hidden selected targets for owners', async ({ page }) => {
  let body: Record<string, unknown> | undefined
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: [] })
    body = route.request().postDataJSON()
    return route.fulfill({ status: 201, json: { ...body, zone_targets: [] } })
  })
  const sheet = await openGrant(page)
  await selectPrincipal(page)
  await selectZoneScope(page)
  const choice = sheet
    .getByRole('group', { name: 'First DNS', exact: true })
    .getByRole('checkbox')
  await choice.check()
  await choice.uncheck()
  await choice.check()
  await page
    .getByRole('combobox', { name: 'Environment role', exact: true })
    .click()
  await page.getByRole('option', { name: 'Owner', exact: true }).click()
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(body).toMatchObject({ role: 'owner', scope: 'all_zones' })
  expect(body).not.toHaveProperty('zone_targets')
})

test('editing zone access keeps the principal fixed without loading identity choices', async ({
  page,
}) => {
  let identityReads = 0
  await page.route(`**${prefix}/grantable-identities?*`, (route) => {
    identityReads++
    return route.abort('blockedbyclient')
  })
  await page.route(`**${prefix}/grants`, (route) =>
    route.fulfill({
      json: [
        {
          principal_kind: 'user',
          principal_id: principal,
          principal_name: 'Automation',
          role: 'viewer',
          scope: 'selected_zones',
          zone_targets: [{ server_id: firstServer, zone_id: zoneId }],
        },
      ],
    }),
  )
  await page.goto(`/environments/${environmentId}/access`)
  await page.getByRole('button', { name: 'Edit zones', exact: true }).click()
  const sheet = page.getByRole('dialog')
  await expect(
    sheet.getByText('Automation · viewer', { exact: true }),
  ).toBeVisible()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await expect(
    sheet
      .getByRole('group', { name: 'First DNS', exact: true })
      .getByRole('checkbox', { name: 'same.example.' }),
  ).toBeChecked()
  expect(identityReads).toBe(0)
})

test('searches grant principals by kind and loads more only on demand', async ({
  page,
}) => {
  const requests: {
    kind: string | null
    search: string | null
    offset: number
  }[] = []
  await page.route(`**${prefix}/grantable-identities?*`, (route) => {
    const params = new URL(route.request().url()).searchParams
    const kind = params.get('principal_kind')
    const search = params.get('search')
    const offset = Number(params.get('offset'))
    const limit = Number(params.get('limit'))
    requests.push({ kind, search, offset })
    const users = [
      {
        principal_kind: 'user',
        principal_id: principal,
        name: 'Automation',
        status: 'active',
      },
      {
        principal_kind: 'user',
        principal_id: 'later',
        name: 'Later user',
        status: 'active',
      },
    ]
    const groups = [
      {
        principal_kind: 'group',
        principal_id: 'operators',
        name: 'Operators',
        status: 'active',
      },
    ]
    const matches = (kind === 'group' ? groups : users).filter(({ name }) =>
      name.toLowerCase().includes(search ?? ''),
    )
    return route.fulfill({
      json: {
        items: matches.slice(offset, offset + 1),
        total: matches.length,
        limit,
        offset,
      },
    })
  })
  const sheet = await openGrant(page)
  const picker = sheet.getByRole('combobox', { name: 'Principal', exact: true })
  const more = sheet.getByRole('button', { name: 'Load more principals' })
  await expect(more).toBeVisible()
  expect(requests).toEqual([{ kind: 'user', search: '', offset: 0 }])
  await more.click()
  await expect(more).not.toBeVisible()
  await picker.click()
  await page.getByRole('option', { name: 'Later user', exact: true }).click()
  expect(requests.at(-1)).toEqual({ kind: 'user', search: '', offset: 1 })

  const search = sheet.getByRole('searchbox', { name: 'Search principals' })
  await search.fill('auto')
  await expect
    .poll(() => requests.at(-1))
    .toEqual({ kind: 'user', search: 'auto', offset: 0 })
  await expect(picker).toContainText('Later user')

  await sheet.getByRole('combobox', { name: 'Principal kind' }).click()
  await page.getByRole('option', { name: 'Group', exact: true }).click()
  await search.fill('opera')
  await expect
    .poll(() => requests.at(-1))
    .toEqual({ kind: 'group', search: 'opera', offset: 0 })
  await picker.click()
  await expect(
    page.getByRole('option', { name: 'Operators', exact: true }),
  ).toBeVisible()
})

for (const viewport of [
  { width: 375, height: 667 },
  { width: 1280, height: 900 },
]) {
  test.describe(`multiselect at ${viewport.width}px`, () => {
    test.use({ hasTouch: viewport.width === 375 })
    test(`zone multiselect shares geometry, search and Escape focus at ${viewport.width}px without closing the grant`, async ({
      page,
    }) => {
      await page.setViewportSize(viewport)
      const longName = `${'long'.repeat(60)}.example.`
      await page.route(`**${prefix}/servers/${firstServer}/zones`, (route) =>
        route.fulfill({
          json: {
            items: [
              {
                role: 'owner',
                id: zoneId,
                name: longName,
                kind: 'native',
                serial: 1,
                rrsets: [],
              },
            ],
          },
        }),
      )
      const sheet = await openGrant(page)
      await selectPrincipal(page)
      await selectZoneScope(page)
      const popup = sheet.locator('div[aria-label="Choose zones"]')
      const bounds = await popup.boundingBox()
      expect(bounds!.x).toBeGreaterThanOrEqual(0)
      expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(viewport.width)
      expect(bounds!.y).toBeGreaterThanOrEqual(0)
      expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(viewport.height)
      const triggerBounds = await sheet
        .getByRole('button', { name: /^Choose zones/ })
        .boundingBox()
      expect(Math.abs(bounds!.x - triggerBounds!.x)).toBeLessThanOrEqual(1)
      expect(
        Math.abs(bounds!.width - triggerBounds!.width),
      ).toBeLessThanOrEqual(1)
      const option = popup.getByRole('checkbox', { name: longName })
      expect(
        await option.evaluate((input) => {
          const row = input.closest('label')!
          return row.scrollWidth <= row.clientWidth
        }),
      ).toBe(true)
      await popup.getByRole('searchbox').fill('Second DNS')
      await expect(option).toHaveCount(0)
      const choice = popup.getByRole('checkbox', { name: 'same.example.' })
      const text = popup.getByText('same.example.', { exact: true })
      if (viewport.width === 375) await text.tap()
      else await text.click()
      await expect(choice).toBeChecked()
      await expect(choice).toBeFocused()
      await expect(popup).toBeVisible()
      const row = popup.locator('label').filter({ hasText: 'same.example.' })
      const rowBounds = await row.boundingBox()
      const position = { x: rowBounds!.width - 3, y: rowBounds!.height / 2 }
      if (viewport.width === 375) await row.tap({ position })
      else await row.click({ position })
      await expect(choice).not.toBeChecked()
      await expect(popup).toBeVisible()
      await choice.check()
      await choice.focus()
      await choice.press('Space')
      await expect(choice).not.toBeChecked()
      await choice.press('Space')
      await expect(choice).toBeChecked()
      await popup.getByRole('searchbox').press('Enter')
      await expect(
        sheet.getByRole('button', { name: 'Grant access', exact: true }),
      ).toBeEnabled()
      await popup.getByRole('searchbox').press('Escape')
      await expect(sheet).toBeVisible()
      const trigger = sheet.getByRole('button', {
        name: 'Choose zones · 1 selected',
      })
      await expect(trigger).toBeFocused()
      await trigger.press('Enter')
      await expect(
        popup.getByRole('checkbox', { name: 'same.example.' }),
      ).toBeChecked()
      await sheet.getByText('Principal kind', { exact: true }).click()
      await expect(popup).not.toBeVisible()
    })
  })
}

for (const operation of ['grant', 'revoke'] as const) {
  test(`${operation} dialog does not carry an Alpha target into cached Beta history`, async ({
    page,
  }) => {
    const beta = '66666666-6666-4666-8666-666666666666'
    const grants = [
      {
        principal_kind: 'user',
        principal_id: principal,
        principal_name: 'Automation',
        role: 'viewer',
        scope: 'all_zones',
        zone_targets: [],
      },
    ]
    const mutations: string[] = []
    await mockEnvironmentCatalog(page, [
      { id: environmentId, name: 'Alpha', role: 'owner' },
      { id: beta, name: 'Beta', role: 'owner' },
    ])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: {
          user_id: environmentId,
          email: 'admin@example.test',
          display_name: 'Admin',
          identity_provider: 'local',
          password_change_required: false,
          csrf_token: 'csrf',
        },
      }),
    )
    await page.route('**/api/v1/environments/*/grants', (route) => {
      if (route.request().method() !== 'GET')
        mutations.push(route.request().url())
      return route.fulfill({ json: operation === 'revoke' ? grants : [] })
    })
    await page.goto(`/environments/${beta}/access`)
    await expect(
      page.getByRole('heading', { name: 'Access', exact: true }),
    ).toBeVisible()
    // TanStack observes same-document history changes. Warm both environment
    // queries, then traverse Back while the first environment's editor is open.
    await page.evaluate(
      (path) => window.history.pushState({ ...window.history.state }, '', path),
      `/environments/${environmentId}/access`,
    )
    await expect(
      page.getByRole('button', { name: /Environment.*Alpha/ }),
    ).toBeVisible()
    if (operation === 'grant') {
      await page
        .getByRole('button', { name: 'Grant access', exact: true })
        .click()
      await selectPrincipal(page)
    } else
      await page.getByRole('button', { name: 'Revoke', exact: true }).click()
    await expect(page.getByRole('dialog')).toBeVisible()
    await page.goBack()
    await expect(page).toHaveURL(`/environments/${beta}/access`)
    await expect(page.getByRole('dialog')).not.toBeVisible()
    await expect(
      page.getByRole('button', { name: /Environment.*Beta/ }),
    ).toBeVisible()
    expect(mutations).toEqual([])
  })
}

test('retains a grant draft through a failed inventory refresh and recovery', async ({
  page,
}) => {
  await page.clock.install()
  let failure: 403 | 503 | undefined
  let reads = 0
  await page.route(`**${prefix}/grants`, (route) => {
    reads += 1
    return failure
      ? route.fulfill({
          status: failure,
          json: {
            type: 'about:blank',
            title: failure === 403 ? 'Forbidden' : 'Service unavailable',
            status: failure,
            detail: 'The grants service is unavailable.',
            code: failure === 403 ? 'permission_denied' : 'service_unavailable',
            request_id: '',
            errors: [],
          },
        })
      : route.fulfill({ json: [] })
  })
  const sheet = await openGrant(page)
  await selectPrincipal(page)
  const selected = sheet.getByRole('combobox', {
    name: 'Principal',
    exact: true,
  })
  await expect(selected).toContainText(principalLabel)
  const readsBeforeFailure = reads
  failure = 503
  await page.clock.fastForward(11_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeFailure)
  await page.clock.runFor(2_000)
  await expect(
    page.getByRole('heading', {
      name: 'Unable to continue',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(selected).toContainText(principalLabel)
  const readsBeforeRecovery = reads
  failure = undefined
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeRecovery)
  await expect(
    page.getByRole('heading', {
      name: 'Unable to continue',
      includeHidden: true,
    }),
  ).not.toBeVisible()
  await expect(
    page.getByRole('heading', {
      name: 'Access',
      exact: true,
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(selected).toContainText(principalLabel)

  const readsBeforeRevocation = reads
  failure = 403
  await page.clock.fastForward(11_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeRevocation)
  await page.clock.runFor(2_000)
  await expect(sheet).not.toBeVisible()
})

test('a grant network failure is visible and retains the chosen principal', async ({
  page,
}) => {
  let rejectCreate = true
  let body: unknown
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: [] })
    if (rejectCreate) return route.abort('failed')
    body = route.request().postDataJSON()
    return route.fulfill({ status: 201, json: body })
  })
  const sheet = await openGrant(page)
  await selectPrincipal(page)
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(
    sheet.getByRole('alert').filter({ hasText: 'Access change failed' }),
  ).toBeVisible()
  await expect(
    sheet.getByRole('combobox', { name: 'Principal', exact: true }),
  ).toContainText(principalLabel)
  rejectCreate = false
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(body).toMatchObject({
    principal_id: principal,
    principal_kind: 'user',
  })
})

test('environment admins manage ordinary grants without owner controls', async ({
  page,
}) => {
  await mockSystemCapabilities(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'admin' },
  ])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'admin@example.test',
        display_name: 'Admin',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
        password_policy: { min_length: 12, max_length: 72 },
      },
    }),
  )
  const grants = [
    {
      principal_id: firstServer,
      principal_name: 'Environment owner',
      role: 'owner',
    },
    { principal_id: principal, principal_name: 'Automation', role: 'viewer' },
  ].map((grant) => ({
    ...grant,
    principal_kind: 'user',
    scope: 'all_zones',
    zone_targets: [],
  }))
  await page.route(`**${prefix}/grants`, (route) =>
    route.fulfill({ json: grants }),
  )
  await page.goto(`/environments/${environmentId}/access`)

  const ownerRow = page
    .getByRole('row')
    .filter({ hasText: 'Environment owner' })
  await expect(ownerRow).toBeVisible()
  await expect(ownerRow.getByRole('combobox')).toHaveCount(0)
  await expect(ownerRow.getByRole('button', { name: 'Revoke' })).toHaveCount(0)

  const viewerRow = page.getByRole('row').filter({ hasText: 'Automation' })
  await expect(viewerRow.getByRole('button', { name: 'Revoke' })).toBeVisible()
  await viewerRow.getByRole('combobox', { name: 'Role for Automation' }).click()
  await expect(page.getByRole('option', { name: 'Operator' })).toBeVisible()
  await expect(
    page.getByRole('option', { name: 'Owner', exact: true }),
  ).toHaveCount(0)
  await page.keyboard.press('Escape')

  await page.getByRole('button', { name: 'Grant access', exact: true }).click()
  await page.getByRole('combobox', { name: 'Environment role' }).click()
  await expect(page.getByRole('option', { name: 'Operator' })).toBeVisible()
  await expect(
    page.getByRole('option', { name: 'Owner', exact: true }),
  ).toHaveCount(0)
})

test('a role change disables its selector until the saved role is refreshed', async ({
  page,
}) => {
  let role = 'viewer'
  let release = () => {}
  const gate = new Promise<void>((resolve) => {
    release = resolve
  })
  const grant = () => ({
    principal_kind: 'user',
    principal_id: principal,
    principal_name: 'Automation',
    role,
    scope: 'all_zones',
    zone_targets: [],
  })
  await page.route(`**${prefix}/grants`, (route) =>
    route.fulfill({ json: [grant()] }),
  )
  await page.route(
    `**${prefix}/grants/user/${principal}/viewer`,
    async (route) => {
      const body = route.request().postDataJSON() as { role: string }
      await gate
      role = body.role
      await route.fulfill({ json: grant() })
    },
  )
  await page.goto(`/environments/${environmentId}/access`)
  const selector = page.getByRole('combobox', {
    name: 'Role for Automation',
    exact: true,
  })
  await selector.click()
  await page.getByRole('option', { name: 'Operator', exact: true }).click()
  await expect(selector).toBeDisabled()
  release()
  await expect(selector).toBeEnabled()
  await expect(selector).toContainText('Operator')
})

test('keeps revocation errors in their confirmation and inline role errors on the page', async ({
  page,
}) => {
  const grant = {
    principal_kind: 'user',
    principal_id: principal,
    principal_name: 'Automation',
    role: 'viewer',
    scope: 'all_zones',
    zone_targets: [],
  }
  const roleError = 'A required service is temporarily unavailable'
  const revokeError = 'The requested state conflicts with existing state'
  let rejectRevoke = true
  let revoked = false
  await page.route(`**${prefix}/grants`, (route) =>
    route.fulfill({ json: revoked ? [] : [grant] }),
  )
  await page.route(`**${prefix}/grants/user/${principal}/viewer`, (route) => {
    const roleChange = route.request().method() === 'PATCH'
    if (roleChange || rejectRevoke) {
      const status = roleChange ? 503 : 409
      return route.fulfill({
        status,
        json: {
          type: 'about:blank',
          title: 'Request failed',
          status,
          detail: roleChange ? roleError : revokeError,
          code: roleChange ? 'dependency_unavailable' : 'conflict',
          request_id: '',
          errors: [],
        },
      })
    }
    expect(route.request().method()).toBe('DELETE')
    revoked = true
    return route.fulfill({ status: 204 })
  })
  await page.goto(`/environments/${environmentId}/access`)
  await page.getByRole('combobox', { name: 'Role for Automation' }).click()
  await page.getByRole('option', { name: 'Operator', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText(roleError)

  await page.getByRole('button', { name: 'Revoke', exact: true }).click()
  const confirmation = page.getByRole('dialog', { name: 'Revoke Automation?' })
  await confirmation.getByRole('button', { name: 'Revoke access' }).click()
  await expect(confirmation.getByRole('alert')).toContainText(revokeError)
  await expect(
    page.getByRole('alert', { includeHidden: true }).filter({
      hasText: revokeError,
    }),
  ).toHaveCount(1)
  await confirmation
    .getByRole('button', { name: 'Cancel', exact: true })
    .click()
  await expect(page.getByRole('alert')).toContainText(roleError)
  await expect(page.getByRole('alert')).not.toContainText(revokeError)

  await page.getByRole('button', { name: 'Revoke', exact: true }).click()
  await expect(confirmation.getByRole('alert')).toHaveCount(0)
  rejectRevoke = false
  await confirmation.getByRole('button', { name: 'Revoke access' }).click()
  await expect(confirmation).not.toBeVisible()
  expect(revoked).toBe(true)
  await expect(page.getByRole('alert')).toContainText(roleError)
})
