import { expect, test, type Page } from '@playwright/test'
import {
  mockApplicationReads,
  mockSystemCapabilities,
  problem,
} from './helpers/application'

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
  await mockApplicationReads(page, true)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [firstServer, secondServer].map((id, index) => ({
          role: 'viewer',
          id,
          environment_id: environmentId,
          name: index ? 'Second DNS' : 'First DNS',
          provider: 'fixture-dns',
          provider_name: 'Fixture DNS',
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
  await expect(
    dialog.getByText(/including ownership and deletion/),
  ).toBeVisible()
  await expect(
    dialog.getByText(/Environment-wide admins.*non-owner grants/),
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
        json: problem(503, 'Authorization is temporarily unavailable.'),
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
  const search = sheet.getByRole('searchbox', { name: 'Search choose zones' })
  await search.fill('Second DNS')
  await expect(first).toHaveCount(0)
  await second.check()
  await search.clear()
  await expect(first).toBeChecked()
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

  // A changed target set can be visible even when the PATCH result was lost.
  await page.route(`**${prefix}/grants/user/${principal}/viewer`, (route) => {
    expect(route.request().method()).toBe('PATCH')
    grants = [{ ...(grants[0] as object), ...route.request().postDataJSON() }]
    return route.fulfill({
      status: 503,
      json: {
        ...problem(503, 'Check current access.'),
        code: 'authorization_write_unconfirmed',
      },
    })
  })
  await page.getByRole('button', { name: 'Edit zones', exact: true }).click()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await first.check()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  const save = sheet.getByRole('button', { name: 'Save zones', exact: true })
  await save.click()
  await expect(sheet.getByRole('alert')).toContainText(
    'Access change unconfirmed',
  )
  await expect(save).toBeDisabled()
})

test('does not submit hidden selected targets for owners', async ({ page }) => {
  await mockSystemCapabilities(page)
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
  await page.clock.install()
  let identityReads = 0
  let source = firstServer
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
          zone_targets: [{ server_id: source, zone_id: zoneId }],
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

  // A different administrator changed the target set without changing the role.
  source = secondServer
  await page.clock.fastForward(11_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect(sheet).not.toBeVisible()
  await page.getByRole('button', { name: 'Edit zones', exact: true }).click()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await expect(
    sheet
      .getByRole('group', { name: 'Second DNS', exact: true })
      .getByRole('checkbox', { name: 'same.example.' }),
  ).toBeChecked()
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
        name: 'Operators team',
        status: 'active',
      },
      {
        principal_kind: 'group',
        principal_id: 'other',
        name: 'Operators  team',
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
  await page
    .getByRole('option', { name: 'Operators team', exact: true })
    .click()
  // The retained selection and a new search result look identical without IDs.
  await search.fill('operators  team')
  await expect(picker).toContainText('· operators')
  await picker.click()
  await page
    .getByRole('option', { name: 'Operators team · other', exact: true })
    .click()
  const submitted = page.waitForRequest(
    (request) =>
      request.method() === 'POST' && request.url().endsWith(`${prefix}/grants`),
  )
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  expect((await submitted).postDataJSON()).toMatchObject({
    principal_kind: 'group',
    principal_id: 'other',
  })
})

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
    const grantPaths = [environmentId, beta].map(
      (id) => `/api/v1/environments/${id}/grants`,
    )
    await page.route(
      ({ pathname }) =>
        grantPaths.some(
          (path) => pathname === path || pathname.startsWith(`${path}/`),
        ),
      (route) => {
        if (route.request().method() !== 'GET')
          mutations.push(route.request().url())
        return route.fulfill({ json: operation === 'revoke' ? grants : [] })
      },
    )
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

test('retains an unconfirmed grant and draft through a failed refresh until access is denied', async ({
  page,
}) => {
  await page.clock.install()
  let failure: 403 | 503 | undefined
  let reads = 0
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'POST') {
      failure = 503
      return route.fulfill({
        status: 503,
        json: {
          ...problem(503, 'Check current grants before retrying.'),
          code: 'authorization_write_unconfirmed',
        },
      })
    }
    reads += 1
    return failure
      ? route.fulfill({
          status: failure,
          json: problem(failure, 'The grants service is unavailable.'),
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
  const submit = sheet.getByRole('button', {
    name: 'Grant access',
    exact: true,
  })
  await submit.click()
  const retry = sheet.getByRole('button', { name: 'Try again' })
  await expect(retry).toBeVisible()
  await expect(sheet.getByText('Access change unconfirmed')).toBeVisible()
  await expect(selected).toContainText(principalLabel)
  await expect(submit).toBeDisabled()
  failure = undefined
  await retry.click()
  await expect(retry).not.toBeVisible()
  await expect(submit).toBeEnabled()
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

test('a grant network failure is visible and retains the chosen principal and role', async ({
  page,
}) => {
  let attempts = 0
  let rejectCreate = true
  let body: unknown
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: [] })
    attempts++
    if (rejectCreate) return route.abort('failed')
    body = route.request().postDataJSON()
    return route.fulfill({ status: 201, json: body })
  })
  const sheet = await openGrant(page)
  await selectPrincipal(page)
  await sheet.getByRole('combobox', { name: 'Environment role' }).click()
  await page.getByRole('option', { name: 'Operator', exact: true }).click()
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(
    sheet.getByRole('alert').filter({ hasText: 'Access change unconfirmed' }),
  ).toContainText('Check current access')
  await expect(
    sheet.getByRole('combobox', { name: 'Principal', exact: true }),
  ).toContainText(principalLabel)
  expect(attempts).toBe(1)
  rejectCreate = false
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(body).toMatchObject({
    principal_id: principal,
    principal_kind: 'user',
    role: 'operator',
  })
})

test('environment admins manage ordinary grants without owner controls', async ({
  page,
}) => {
  await mockSystemCapabilities(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'admin' },
  ])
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
  await page.clock.install()
  let role = 'viewer'
  const gate = Promise.withResolvers<void>()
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
      await gate.promise
      role = body.role
      await route.fulfill({ json: grant() })
    },
  )
  await page.goto(`/environments/${environmentId}/access`)
  const selector = page.getByRole('combobox', {
    name: 'Role for Automation',
    exact: true,
  })
  await expect(selector).toBeEnabled()
  const refresh = Promise.withResolvers<void>()
  await page.route(
    `**${prefix}/grants`,
    async (route) => {
      await refresh.promise
      await route.fulfill({ json: [grant()] })
    },
    { times: 1 },
  )
  await page.clock.fastForward(11_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect(selector).toBeDisabled()
  refresh.resolve()
  await expect(selector).toBeEnabled()
  await selector.click()
  await page.getByRole('option', { name: 'Operator', exact: true }).click()
  await expect(selector).toBeDisabled()
  gate.resolve()
  await expect(selector).toBeEnabled()
  await expect(selector).toContainText('Operator')
})

test('keeps an unconfirmed revocation visible after the grant disappears', async ({
  page,
}) => {
  const grant = {
    principal_id: principal,
    principal_kind: 'user',
    principal_name: 'Member',
    role: 'viewer',
    scope: 'all_zones',
    zone_targets: [],
  }
  let attempts = 0
  await page.route(`**${prefix}/grants`, (route) =>
    route.fulfill({ json: attempts ? [] : [grant] }),
  )
  await page.route(`**${prefix}/grants/user/${principal}/viewer`, (route) => {
    expect(route.request().method()).toBe('DELETE')
    attempts++
    return route.fulfill({
      status: 503,
      json: {
        ...problem(503, 'Check current access.'),
        code: 'authorization_write_unconfirmed',
      },
    })
  })
  await page.goto(`/environments/${environmentId}/access`)
  await page.getByRole('button', { name: 'Revoke', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Revoke Member?' })
  const submit = dialog.getByRole('button', { name: 'Revoke access' })
  await submit.click()
  await expect(dialog.getByRole('alert')).toContainText(
    'Access change unconfirmed',
  )
  await expect(submit).toBeDisabled()
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(
    page.getByRole('button', { name: 'Revoke', exact: true }),
  ).toHaveCount(0)
  expect(attempts).toBe(1)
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
  const roleError =
    'The access change may still take effect. Check current access before trying again.'
  let roleChanges = 0
  let failRefresh = false
  const revokeError = 'The requested state conflicts with existing state'
  let rejectRevoke = true
  let revoked = false
  await page.route(`**${prefix}/grants`, (route) =>
    failRefresh
      ? route.fulfill({ status: 503, json: problem(503) })
      : route.fulfill({ json: revoked ? [] : [grant] }),
  )
  await page.route(`**${prefix}/grants/user/${principal}/viewer`, (route) => {
    if (route.request().method() === 'PATCH') {
      roleChanges++
      failRefresh = true
      return route.fulfill({
        status: 503,
        json: {
          ...problem(503, roleError),
          code: 'authorization_write_unconfirmed',
        },
      })
    }
    if (rejectRevoke)
      return route.fulfill({ status: 409, json: problem(409, revokeError) })
    expect(route.request().method()).toBe('DELETE')
    revoked = true
    return route.fulfill({ status: 204 })
  })
  await page.goto(`/environments/${environmentId}/access`)
  const role = page.getByRole('combobox', { name: 'Role for Automation' })
  await role.click()
  await page.getByRole('option', { name: 'Operator', exact: true }).click()
  await expect(page.getByText('Access could not be loaded')).toBeVisible()
  await expect(
    page.getByRole('alert').filter({ hasText: roleError }),
  ).toContainText('Access change unconfirmed')
  failRefresh = false
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(role).toBeVisible()
  await expect(page.getByRole('alert')).toContainText(roleError)
  expect(roleChanges).toBe(1)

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
