import { expect, test } from '@playwright/test'
import {
  applicationName,
  environmentId,
  mockSystemCapabilities,
  problem,
} from './helpers/application'
import {
  mockAccess,
  principal,
  prefix,
  principalLabel,
  openGrant,
  selectPrincipal,
} from './helpers/access'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

const ownerId = '22222222-2222-4222-8222-222222222222'
test.beforeEach(async ({ page }) => mockAccess(page))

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
    dialog.getByText(/including ownership and deletion/),
  ).toBeVisible()
  await expect(
    dialog.getByText(
      /Environment-wide admins can rename the environment and manage non-owner grants/,
    ),
  ).toBeVisible()
  await expect(
    dialog.getByText('Environment-wide', { exact: true }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(guide).toBeFocused()
})

test('distinguishes identical profile claims when granting ownership', async ({
  page,
}) => {
  await mockSystemCapabilities(page)
  const other = '55555555-5555-4555-8555-555555555555'
  const grants = [
    {
      principal_kind: 'user',
      principal_id: principal,
      principal_name: 'Zeta person',
      principal_email: 'zeta@example.test',
      role: 'viewer',
      scope: 'environment',
      targets: [],
    },
    {
      principal_kind: 'group',
      principal_id: '66666666-6666-4666-8666-666666666666',
      principal_name: 'Alpha team',
      role: 'viewer',
      scope: 'environment',
      targets: [],
    },
    {
      principal_kind: 'service_account',
      principal_id: '77777777-7777-4777-8777-777777777777',
      principal_name: 'Beta automation',
      role: 'viewer',
      scope: 'environment',
      targets: [],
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
  await sheet.getByRole('combobox', { name: 'Environment role' }).click()
  await page.getByRole('option', { name: 'Owner', exact: true }).click()
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(body).toEqual({
    principal_kind: 'user',
    principal_id: other,
    role: 'owner',
    scope: 'environment',
  })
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
        scope: 'environment',
        targets: [],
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

test('grant retries preserve the draft and distinguish rejection from a lost reply', async ({
  page,
}) => {
  const attempts: unknown[] = []
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: [] })
    const body = route.request().postDataJSON()
    attempts.push(body)
    if (attempts.length === 1)
      return route.fulfill({
        status: 503,
        json: problem(503, 'Authorization is temporarily unavailable.'),
      })
    if (attempts.length === 2) return route.abort('failed')
    return route.fulfill({ status: 201, json: body })
  })
  const sheet = await openGrant(page)
  await selectPrincipal(page)
  const submit = sheet.getByRole('button', {
    name: 'Grant access',
    exact: true,
  })
  await submit.click()
  await expect(
    sheet.getByText('Authorization is temporarily unavailable.'),
  ).toBeVisible()
  expect(attempts).toMatchObject([
    {
      principal_kind: 'user',
      principal_id: principal,
      role: 'viewer',
      scope: 'environment',
    },
  ])
  await sheet.getByRole('combobox', { name: 'Environment role' }).click()
  await page.getByRole('option', { name: 'Operator', exact: true }).click()
  await submit.click()
  await expect(
    sheet.getByRole('alert').filter({ hasText: 'Access change unconfirmed' }),
  ).toContainText('Check current access')
  await expect(
    sheet.getByRole('combobox', { name: 'Principal', exact: true }),
  ).toContainText(principalLabel)
  expect(attempts).toHaveLength(2)
  await submit.click()
  await expect(sheet).not.toBeVisible()
  expect(attempts[2]).toMatchObject({
    principal_id: principal,
    principal_kind: 'user',
    role: 'operator',
  })
  expect(attempts[2]).toEqual(attempts[1])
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
      principal_id: ownerId,
      principal_name: 'Environment owner',
      role: 'owner',
    },
    { principal_id: principal, principal_name: 'Automation', role: 'viewer' },
  ].map((grant) => ({
    ...grant,
    principal_kind: 'user',
    scope: 'environment',
    targets: [],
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
    scope: 'environment',
    targets: [],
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

test('drops a stale revocation on parent change but keeps an unconfirmed result', async ({
  page,
}) => {
  await page.clock.install()
  const grant = {
    principal_id: principal,
    principal_kind: 'user',
    principal_name: 'Member',
    role: 'viewer',
    scope: 'selected_items',
    targets: [
      { parent: { kind: 'fixture', id: ownerId }, item_id: 'same/item' },
    ],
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
  await expect(page).toHaveTitle(`Access – ${applicationName}`)
  await expect(page.getByText('1 selected item', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: /^Edit / })).toHaveCount(0)
  await page.getByRole('button', { name: 'Revoke', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Revoke Member?' })
  await expect(dialog).toBeVisible()
  grant.targets[0]!.parent.id = '88888888-8888-4888-8888-888888888888'
  await page.clock.fastForward(11_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect(dialog).not.toBeVisible()
  expect(attempts).toBe(0)
  await page.getByRole('button', { name: 'Revoke', exact: true }).click()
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
    scope: 'environment',
    targets: [],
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
