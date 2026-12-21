import { expect, test } from '@playwright/test'
import {
  applicationName,
  emptyOverviewHeading,
  mockApplicationReads,
  mockEmptyDirectory,
  problem,
  session,
} from './helpers/application'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => {
  await mockApplicationReads(page, true)
  await mockEmptyDirectory(page)
})

test('pauses a group draft during an access outage and withdraws it after revocation', async ({
  page,
}) => {
  await page.clock.install()
  let allowed: boolean | undefined = true
  await page.route('**/api/v1/system/capabilities', (route) =>
    allowed === undefined
      ? route.fulfill({ status: 503, json: problem(503) })
      : route.fulfill({ json: { is_system_admin: allowed } }),
  )
  await page.goto('/identities?tab=groups')
  await page.getByRole('button', { name: 'Create group' }).click()
  const name = page.getByRole('textbox', { name: 'Name', exact: true })
  await name.fill('Operators')
  allowed = undefined
  const failed = page.waitForResponse('**/api/v1/system/capabilities')
  await page.clock.fastForward(31_000)
  await failed
  await page.clock.fastForward(2_000)
  const retry = page.getByRole('button', { name: 'Retry access check' })
  await expect(retry).toBeVisible()
  await page.route('**/auth/logout', (route) => route.abort('failed'))
  const dialog = page.getByRole('dialog', {
    name: 'Administrator access could not be verified',
  })
  const rechecked = page.waitForResponse('**/api/v1/session')
  await dialog.getByRole('button', { name: 'Sign out' }).click()
  expect((await rechecked).status()).toBe(200)
  await expect(dialog.getByRole('alert')).toBeVisible()
  await expect(retry).toBeEnabled()
  allowed = true
  await retry.click()
  await expect(name).toHaveValue('Operators')

  // Only the administrator list is stale. Its denial should prompt a
  // capability recheck before the next scheduled poll.
  allowed = false
  await page.route('**/api/v1/system/administrators', (route) =>
    route.fulfill({ status: 403, json: problem(403) }),
  )
  await page.clock.fastForward(16_000)
  await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')))
  await expect(
    page.getByText('Identity administration is restricted'),
  ).toBeVisible()
  await expect(page.getByRole('dialog')).toHaveCount(0)

  // The session survived the lost sign-out response. A later 401 is ordinary expiry.
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ status: 401, json: problem(401) }),
  )
  await page.clock.fastForward(31_000)
  await expect(page).toHaveURL(/\/session\/ended\?reason=expired&/)
})

test('losing access away from the directory clears its cached groups', async ({
  page,
}) => {
  await page.clock.install()
  let access: boolean | 403 | 503 = true
  await page.route('**/api/v1/system/capabilities', (route) =>
    typeof access === 'boolean'
      ? route.fulfill({ json: { is_system_admin: access } })
      : route.fulfill({ status: access, json: problem(access) }),
  )
  const groups = '**/api/v1/groups?*'
  const group = {
    id: 'cf4fa8d4-ac5d-4c79-ab2a-b5759b83253e',
    name: 'Former team',
    member_ids: [],
  }
  await page.route(groups, (route) =>
    route.fulfill({ json: { items: [group], total: 1, limit: 20, offset: 0 } }),
  )
  await page.goto('/identities?tab=groups')
  const former = page.getByText(group.name, { exact: true })
  await expect(former).toBeVisible()
  await page.getByRole('link', { name: `${applicationName} overview` }).click()
  await expect(page).not.toHaveURL(/identities/)
  const identities = page.getByRole('link', { name: 'Identities', exact: true })
  await expect(identities).toBeVisible()
  access = 403
  await page.clock.fastForward(31_000)
  await expect(identities).toHaveCount(0)

  // A later outage must not reveal the snapshot withdrawn by the denial.
  access = 503
  const failed = page.waitForResponse('**/api/v1/system/capabilities')
  await page.clock.fastForward(31_000)
  await failed
  await page.clock.fastForward(2_000)
  await page.goBack()
  const retry = page.getByRole('button', { name: 'Retry access check' })
  await expect(retry).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Create group', includeHidden: true }),
  ).toHaveCount(0)

  access = true
  const pending = page.waitForRequest(groups)
  const { promise, resolve } = Promise.withResolvers<void>()
  await page.route(groups, async (route) => {
    await promise
    await route.fallback()
  })
  await retry.click()
  await pending
  await expect(page.getByText('Loading identities…')).toBeVisible()
  await expect(former).toHaveCount(0)
  access = false
  await page.clock.fastForward(31_000)
  await expect(
    page.getByText('Identity administration is restricted'),
  ).toBeVisible()
  resolve()
  await expect(former).toHaveCount(0)
})

test('retries a denied directory read when administrator access is still granted', async ({
  page,
}) => {
  await page.route(
    '**/api/v1/users?*',
    (route) => route.fulfill({ status: 403, json: problem(403) }),
    { times: 1 },
  )
  await page.goto('/identities')
  await expect(
    page.getByText('Identity administration is restricted'),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByRole('searchbox')).toBeVisible()
})

test('identity titles recover on retry and navigation after an error', async ({
  page,
}) => {
  let unavailable = true
  await page.route('**/api/v1/groups?*', (route) =>
    unavailable
      ? route.fulfill({ status: 503, json: problem(503) })
      : route.fallback(),
  )
  await page.goto('/identities?tab=groups')
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle(`Error – ${applicationName}`)
  unavailable = false
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(page.getByRole('searchbox')).toBeVisible()
  await expect(page).toHaveTitle(`Identities – ${applicationName}`)
  unavailable = true
  await page.getByRole('searchbox').fill('Operators')
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle(`Error – ${applicationName}`)
  // The default tab shares the same route title as the failed group search.
  await page.getByRole('link', { name: 'Identities', exact: true }).click()
  await expect(page).toHaveURL(/\/identities$/)
  await expect(page.getByRole('searchbox')).toBeVisible()
  await expect(page).toHaveTitle(`Identities – ${applicationName}`)
  await page.goBack()
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle(`Error – ${applicationName}`)
  await page.getByRole('link', { name: `${applicationName} overview` }).click()
  await expect(
    page.getByRole('heading', { name: emptyOverviewHeading, exact: true }),
  ).toBeVisible()
  await expect(page).toHaveTitle(`Overview – ${applicationName}`)
  await expect(page.locator('head title')).toHaveCount(1)
})

test('explains required names and restores submission after correction', async ({
  page,
}) => {
  await page.goto('/identities')

  for (const { tab, action, error } of [
    { tab: /^Groups/, action: 'Create group', error: 'Name is required.' },
    {
      tab: /Service accounts/,
      action: 'Create service account',
      error: 'A name is required.',
    },
  ]) {
    await page.getByRole('tab', { name: tab }).click()
    await page.getByRole('button', { name: action, exact: true }).click()
    const sheet = page.getByRole('dialog', { name: action, exact: true })
    if (action === 'Create group') {
      const source = sheet.getByRole('combobox', { name: 'Group source' })
      await expect(source).toContainText('Local')
      await expect(source).toBeDisabled()
    }
    const name = sheet.getByRole('textbox', { name: 'Name', exact: true })
    const submit = sheet.getByRole('button', { name: action, exact: true })
    await name.fill('Operators')
    await expect(submit).toBeEnabled()
    await name.clear()
    await expect(sheet.getByRole('alert')).toHaveText(error)
    await expect(name).toHaveAttribute('aria-invalid', 'true')
    await expect(name).toHaveAccessibleDescription(error)
    await expect(submit).toBeDisabled()
    await name.fill('Operators')
    await expect(sheet.getByRole('alert')).toHaveCount(0)
    await expect(name).not.toHaveAttribute('aria-invalid', 'true')
    await expect(submit).toBeEnabled()
    await sheet.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(sheet).not.toBeVisible()
  }
})

test('links a directory group and shows its read-only membership', async ({
  page,
}) => {
  const groupId = '66666666-6666-4666-8666-666666666666'
  const member = {
    id: '44444444-4444-4444-8444-444444444444',
    display_name: 'Directory member',
    email: 'member@example.test',
  }
  const providers = ['oidc', 'ldap']
  let created: object | undefined
  let submitted: unknown
  const membershipRequests: string[] = []
  await page.route('**/api/v1/groups?*', (route) =>
    route.fulfill({
      json: {
        items: created ? [created] : [],
        total: created ? 1 : 0,
        limit: 50,
        offset: 0,
        directory_providers: providers,
      },
    }),
  )
  await page.route('**/api/v1/groups', (route) => {
    const body = route.request().postDataJSON()
    submitted = body
    created = { ...body, id: groupId, member_ids: [member.id] }
    return route.fulfill({ status: 201, json: created })
  })
  await page.route(`**/api/v1/groups/${groupId}/members`, (route) => {
    membershipRequests.push(route.request().method())
    return route.fulfill({ json: [member] })
  })

  await page.goto('/identities')
  await page.getByRole('tab', { name: /^Groups/ }).click()
  await page.getByRole('button', { name: 'Create group', exact: true }).click()
  const form = page.getByRole('dialog', { name: 'Create group' })
  await expect(
    form.getByRole('button', { name: /^Choose members/ }),
  ).toBeVisible()
  await form
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Release managers')
  await form.getByRole('combobox', { name: 'Group source' }).click()
  await expect(page.getByRole('option', { name: 'OIDC' })).toBeVisible()
  await page.getByRole('option', { name: 'LDAP' }).click()
  await expect(
    form.getByRole('button', { name: /^Choose members/ }),
  ).toHaveCount(0)
  await form
    .getByRole('textbox', { name: 'Directory group' })
    .fill('release-managers')
  await form.getByRole('button', { name: 'Create group', exact: true }).click()
  await expect(form).not.toBeVisible()
  expect(submitted).toEqual({
    name: 'Release managers',
    description: '',
    directory_source: { provider: 'ldap', group: 'release-managers' },
  })

  await expect(page.getByRole('columnheader', { name: 'Source' })).toBeVisible()
  const row = page.getByRole('row', { name: /Release managers/ })
  await expect(
    row.getByRole('cell', { name: 'LDAP', exact: true }),
  ).toBeVisible()
  await row.getByRole('button', { name: 'Edit', exact: true }).click()
  const edit = page.getByRole('dialog', { name: 'Edit group' })
  const source = edit.getByRole('combobox', { name: 'Group source' })
  await expect(source).toContainText('LDAP')
  await expect(source).toBeDisabled()
  const directoryGroup = edit.getByRole('textbox', { name: 'Directory group' })
  await expect(directoryGroup).toHaveValue('release-managers')
  await expect(directoryGroup).toBeDisabled()
  await expect(
    edit.getByRole('list', { name: 'Directory group members' }),
  ).toContainText('Directory member')
  await expect(
    edit.getByRole('button', { name: /^Choose members/ }),
  ).toHaveCount(0)
  await page.keyboard.press('Escape')
  await expect(edit).not.toBeVisible()
  providers.pop()
  await page.reload()
  await row.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(edit.getByText('Directory source is unavailable.')).toBeVisible()
  await expect(edit.getByText(member.display_name)).toHaveCount(0)
  expect(membershipRequests).toEqual(['GET'])
})

for (const change of ['deleted', 'disabled'] as const) {
  test(`keeps a ${change} draft member removable after refreshing users`, async ({
    page,
  }) => {
    await page.clock.install()
    const groupID = '66666666-6666-4666-8666-666666666666'
    const retainedID = '44444444-4444-4444-8444-444444444444'
    const changingID = '55555555-5555-4555-8555-555555555555'
    const replacementID = '77777777-7777-4777-8777-777777777777'
    let users = [
      { id: retainedID, display_name: 'Existing member', status: 'disabled' },
      { id: changingID, display_name: 'Draft member', status: 'active' },
      { id: replacementID, display_name: 'Replacement', status: 'active' },
      {
        id: '88888888-8888-4888-8888-888888888888',
        display_name: 'Other disabled user',
        status: 'disabled',
      },
    ].map((user, index) => ({
      ...user,
      email: `member-${index}@example.test`,
      identity_provider: 'local',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }))
    let group = {
      id: groupID,
      name: 'Operators',
      member_ids: [retainedID],
    }
    let body: unknown
    await page.route('**/api/v1/users?*', (route) =>
      route.fulfill({
        json: { items: users, total: users.length, limit: 100, offset: 0 },
      }),
    )
    await page.route('**/api/v1/groups**', (route) => {
      if (route.request().method() === 'GET')
        return route.fulfill({
          json: { items: [group], total: 1, limit: 50, offset: 0 },
        })
      body = route.request().postDataJSON()
      group = { ...group, member_ids: route.request().postDataJSON().user_ids }
      return route.fulfill({ json: group })
    })
    await page.goto('/identities')
    await page.getByRole('tab', { name: /^Groups/ }).click()
    await page
      .getByRole('tabpanel', { name: /^Groups/ })
      .getByRole('button', { name: 'Edit', exact: true })
      .click()
    const sheet = page.getByRole('dialog', { name: 'Edit group' })
    await sheet.getByRole('button', { name: /^Choose members/ }).click()
    await expect(
      sheet.getByRole('checkbox', { name: /Existing member/ }),
    ).toBeChecked()
    await expect(
      sheet.getByRole('checkbox', { name: /Other disabled user/ }),
    ).toHaveCount(0)
    await sheet.getByRole('checkbox', { name: /Draft member/ }).check()

    users =
      change === 'deleted'
        ? users.filter(({ id }) => id !== changingID)
        : users.map((user) =>
            user.id === changingID ? { ...user, status: 'disabled' } : user,
          )
    await page.clock.fastForward(16_000)
    const refreshed = page.waitForResponse('**/api/v1/users?*')
    await page.evaluate(() =>
      window.dispatchEvent(new Event('visibilitychange')),
    )
    await refreshed
    const retainedDraft = sheet.getByRole('checkbox', {
      name: change === 'deleted' ? 'User (name unavailable)' : /Draft member/,
    })
    await expect(retainedDraft).toBeChecked()
    await retainedDraft.click()
    await expect(retainedDraft).toHaveCount(0)
    await sheet.getByRole('checkbox', { name: /Replacement/ }).check()
    await sheet.getByRole('searchbox').press('Escape')
    await sheet
      .getByRole('button', { name: 'Save changes', exact: true })
      .click()
    await expect(sheet).not.toBeVisible()
    expect(body).toEqual({ user_ids: [retainedID, replacementID] })
  })
}

test('distinguishes provider identities when assigning group membership', async ({
  page,
}) => {
  const localID = '44444444-4444-4444-8444-444444444444'
  const corporateID = '55555555-5555-4555-8555-555555555555'
  const otherCorporateID = '77777777-7777-4777-8777-777777777777'
  const groupID = '66666666-6666-4666-8666-666666666666'
  await page.route('**/api/v1/users**', (route) =>
    route.fulfill({
      json: {
        items: [
          { id: localID, identity_provider: 'local' },
          { id: corporateID, identity_provider: 'oidc' },
          { id: otherCorporateID, identity_provider: 'oidc' },
        ].map((identity) => ({
          ...identity,
          display_name: 'Same profile',
          email: 'shared@example.test',
          status: 'active',
          must_change_password: false,
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        })),
        total: 3,
        limit: 100,
        offset: 0,
      },
    }),
  )
  let body: unknown
  await page.route('**/api/v1/groups**', (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({
        json: { items: [], total: 0, limit: 50, offset: 0 },
      })
    if (route.request().method() === 'PUT') {
      body = route.request().postDataJSON()
      return route.fulfill({
        json: {
          id: groupID,
          name: 'Operators',
          member_ids: [corporateID],
        },
      })
    }
    return route.fulfill({
      status: 201,
      json: {
        id: groupID,
        name: 'Operators',
        member_ids: [],
      },
    })
  })
  await page.goto('/identities')
  await page.getByRole('tab', { name: /^Groups/ }).click()
  await page.getByRole('button', { name: 'Create group', exact: true }).click()
  const sheet = page.getByRole('dialog')
  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Operators')
  await sheet.getByRole('button', { name: 'Choose members' }).click()
  const local = sheet.getByRole('checkbox', {
    name: 'Same profile · shared@example.test · Local',
  })
  const corporate = sheet.getByRole('checkbox', {
    name: 'Same profile · shared@example.test · OIDC · 1',
  })
  await expect(
    sheet.getByRole('checkbox', {
      name: 'Same profile · shared@example.test · OIDC · 2',
    }),
  ).not.toBeChecked()
  await expect(local).not.toBeChecked()
  await corporate.check()
  await sheet.getByRole('button', { name: 'Create group', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(body).toEqual({ user_ids: [corporateID] })
})

test('renames a group without restoring a concurrently removed member', async ({
  page,
}) => {
  const groupID = '66666666-6666-4666-8666-666666666666'
  const memberID = '55555555-5555-4555-8555-555555555555'
  let group = {
    id: groupID,
    name: 'Operators',
    description: 'Production operators',
    member_ids: [memberID],
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  const writes: { method: string; body: unknown }[] = []
  await page.route('**/api/v1/groups**', (route) => {
    const method = route.request().method()
    if (method === 'GET')
      return route.fulfill({
        json: { items: [group], total: 1, limit: 50, offset: 0 },
      })
    const body = route.request().postDataJSON()
    writes.push({ method, body })
    group =
      method === 'PATCH'
        ? { ...group, ...body }
        : { ...group, member_ids: body.user_ids }
    return route.fulfill({ json: group })
  })
  await page.goto('/identities')
  await page.getByRole('tab', { name: /^Groups/ }).click()
  await page
    .getByRole('tabpanel', { name: /^Groups/ })
    .getByRole('button', { name: 'Edit', exact: true })
    .click()
  const sheet = page.getByRole('dialog', { name: 'Edit group' })
  await expect(sheet).toBeVisible()
  const source = sheet.getByRole('combobox', { name: 'Group source' })
  await expect(source).toContainText('Local')
  await expect(source).toBeDisabled()
  await expect(
    sheet.getByRole('textbox', { name: 'Directory group' }),
  ).toHaveCount(0)
  group = { ...group, member_ids: [] }
  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Support')
  await sheet.getByRole('button', { name: 'Save changes' }).click()
  await expect(sheet).not.toBeVisible()
  expect(writes).toEqual([{ method: 'PATCH', body: { name: 'Support' } }])
  expect(group.member_ids).toEqual([])
})

test('keeps federated profiles read-only without email-linking them', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        ...session,
        identity_provider: 'oidc',
      },
    }),
  )
  const metadata = {
    email: 'shared@example.test',
    status: 'active',
    must_change_password: false,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  await page.route('**/api/v1/users**', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            ...metadata,
            id: '44444444-4444-4444-8444-444444444444',
            display_name: 'Local profile',
            identity_provider: 'local',
          },
          {
            ...metadata,
            id: '55555555-5555-4555-8555-555555555555',
            display_name: 'Corporate profile',
            identity_provider: 'oidc',
          },
        ],
        total: 2,
        limit: 50,
        offset: 0,
      },
    }),
  )
  await page.goto('/identities')
  const external = page
    .getByRole('row')
    .filter({ hasText: 'Corporate profile' })
  const local = page.getByRole('row').filter({ hasText: 'Local profile' })
  await expect(external.getByText('OIDC', { exact: true })).toBeVisible()
  await expect(
    external.getByRole('button', {
      name: /^(Edit|Reset password)$/,
    }),
  ).toHaveCount(0)
  await expect(
    local.getByRole('button', { name: 'Edit', exact: true }),
  ).toBeEnabled()
  await expect(
    page.getByText('shared@example.test', { exact: true }),
  ).toHaveCount(2)
  await page.getByRole('button', { name: 'Open session menu' }).click()
  const menu = page.getByLabel('Session menu', { exact: true })
  await expect(menu).toBeVisible()
  await expect(
    menu.getByRole('button', { name: 'Change password' }),
  ).toHaveCount(0)
  await page.goto('/session/password-change?redirect=%2F')
  await expect(
    page.getByRole('heading', { name: 'Password managed externally' }),
  ).toBeVisible()
  await expect(page.getByLabel('New password', { exact: true })).toHaveCount(0)
})

test('keeps global administrator confirmations bound to their action and identity', async ({
  page,
}) => {
  const userId = '44444444-4444-4444-8444-444444444444'
  const groupId = '66666666-6666-4666-8666-666666666666'
  const users = [
    {
      id: session.user_id,
      display_name: 'Current operator',
      email: session.email,
    },
    { id: userId, display_name: 'Avery Blythe', email: 'avery@example.test' },
    {
      id: '55555555-5555-4555-8555-555555555555',
      display_name: 'Inactive operator',
      email: 'inactive@example.test',
    },
  ].map((user) => ({
    ...user,
    identity_provider: 'local',
    status:
      user.id === userId || user.id === session.user_id ? 'active' : 'disabled',
    must_change_password: false,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }))
  let administrators = [
    {
      principal_kind: 'user',
      principal_id: session.user_id,
      principal_name: 'Current operator',
    },
    {
      principal_kind: 'group',
      principal_id: groupId,
      principal_name: 'Release operators',
    },
  ]
  const writes: string[] = []
  const grantGate = Promise.withResolvers<void>()
  await page.route('**/api/v1/users?*', (route) =>
    route.fulfill({
      json: { items: users, total: users.length, limit: 20, offset: 0 },
    }),
  )
  await page.route('**/api/v1/groups?*', (route) =>
    route.fulfill({
      json: {
        items: [{ id: groupId, name: 'Release operators', member_ids: [] }],
        total: 1,
        limit: 20,
        offset: 0,
      },
    }),
  )
  await page.route('**/api/v1/system/administrators', (route) =>
    route.fulfill({ json: administrators }),
  )
  let rejectGrant = true
  let rejectRevoke = true
  await page.route(
    `**/api/v1/system/administrators/user/${userId}`,
    async (route) => {
      writes.push(`${route.request().method()} user/${userId}`)
      await grantGate.promise
      if (rejectGrant) {
        rejectGrant = false
        return route.fulfill({
          status: 503,
          json: { ...problem(503), detail: 'Grant unavailable' },
        })
      }
      administrators.push({
        principal_kind: 'user',
        principal_id: userId,
        principal_name: 'Avery Blythe',
      })
      return route.fulfill({ status: 204 })
    },
  )
  await page.route(
    `**/api/v1/system/administrators/group/${groupId}`,
    (route) => {
      writes.push(`${route.request().method()} group/${groupId}`)
      if (route.request().method() === 'PUT') {
        administrators.push({
          principal_kind: 'group',
          principal_id: groupId,
          principal_name: 'Release operators',
        })
        return route.abort('failed')
      }
      if (rejectRevoke) {
        rejectRevoke = false
        return route.fulfill({
          status: 503,
          json: { ...problem(503), detail: 'Revocation unavailable' },
        })
      }
      administrators = administrators.filter(
        ({ principal_id }) => principal_id !== groupId,
      )
      return route.fulfill({ status: 204 })
    },
  )

  await page.goto('/identities')
  const current = page.getByRole('row').filter({ hasText: 'Current operator' })
  await expect(current.getByText('Direct grant', { exact: true })).toBeVisible()
  await expect(current.getByRole('button', { name: 'Revoke' })).toHaveCount(0)
  const disabled = page
    .getByRole('row')
    .filter({ hasText: 'Inactive operator' })
  await expect(disabled.getByText('No direct grant')).toBeVisible()
  await expect(disabled.getByRole('button', { name: 'Grant' })).toHaveCount(0)
  const avery = page.getByRole('row').filter({ hasText: 'Avery Blythe' })
  await avery.getByRole('button', { name: 'Grant', exact: true }).click()
  const grant = page.getByRole('dialog', {
    name: 'Grant global administration to Avery Blythe?',
  })
  await grant.getByRole('button', { name: 'Cancel' }).click()
  await expect(grant).not.toBeVisible()
  expect(writes).toEqual([])

  await avery.getByRole('button', { name: 'Grant', exact: true }).click()
  await grant.getByRole('button', { name: 'Grant administrator' }).click()
  await expect(grant.getByRole('button', { name: 'Working…' })).toBeDisabled()
  await expect(grant.getByRole('button', { name: 'Cancel' })).toBeDisabled()
  await page.keyboard.press('Escape')
  await expect(grant).toBeVisible()
  grantGate.resolve()
  await expect(grant.getByRole('alert')).toContainText('Grant unavailable')
  await grant.getByRole('button', { name: 'Grant administrator' }).click()
  await expect(grant).not.toBeVisible()
  await expect(avery.getByText('Direct grant', { exact: true })).toBeVisible()

  await page.getByRole('tab', { name: /^Groups/ }).click()
  const group = page.getByRole('row').filter({ hasText: 'Release operators' })
  await group.getByRole('button', { name: 'Revoke', exact: true }).click()
  const revoke = page.getByRole('dialog', {
    name: 'Revoke global administration from Release operators?',
  })
  await expect(revoke.getByRole('alert')).toHaveCount(0)
  await revoke.getByRole('button', { name: 'Revoke administrator' }).click()
  await expect(revoke.getByRole('alert')).toContainText(
    'Revocation unavailable',
  )
  await revoke.getByRole('button', { name: 'Revoke administrator' }).click()
  await expect(revoke).not.toBeVisible()
  await expect(group.getByRole('button', { name: 'Grant' })).toBeEnabled()

  // A list refresh can show the change before the lost reply is reported.
  await group.getByRole('button', { name: 'Grant' }).click()
  const replacement = page.getByRole('dialog', {
    name: 'Grant global administration to Release operators?',
  })
  const submit = replacement.getByRole('button', {
    name: 'Grant administrator',
  })
  await submit.click()
  await expect(replacement.getByRole('alert')).toContainText(
    'Access change unconfirmed',
  )
  await expect(submit).toBeDisabled()
  await replacement.getByRole('button', { name: 'Cancel' }).click()
  await expect(group.getByRole('button', { name: 'Revoke' })).toBeEnabled()
  expect(writes).toEqual([
    `PUT user/${userId}`,
    `PUT user/${userId}`,
    `DELETE group/${groupId}`,
    `DELETE group/${groupId}`,
    `PUT group/${groupId}`,
  ])
})

test('lets a system administrator manage a local user without redisplaying passwords', async ({
  page,
}) => {
  const managedUser = {
    id: '44444444-4444-4444-8444-444444444444',
    email: 'alice@example.test',
    identity_provider: 'local',
    display_name: 'Alice Example',
    status: 'active',
    must_change_password: false,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    disabled_at: null,
  }
  let currentUser = managedUser
  let createBody: unknown
  let updateBody: unknown
  let deleted = false
  let rejectDelete = true
  await page.route('**/api/v1/users**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (request.method() === 'GET')
      return route.fulfill({
        json: {
          items: deleted ? [] : [currentUser],
          total: deleted ? 0 : 1,
          limit: 50,
          offset: 0,
        },
      })
    if (request.method() === 'DELETE') {
      if (rejectDelete) {
        currentUser = { ...currentUser, status: 'deleting' }
        return route.fulfill({ status: 503, json: problem(503) })
      }
      deleted = true
      return route.fulfill({ status: 204 })
    }
    if (request.method() === 'POST' && url.pathname.endsWith('/disable')) {
      currentUser = { ...currentUser, status: 'disabled' }
      return route.fulfill({ json: currentUser })
    }
    if (request.method() === 'POST' && url.pathname.endsWith('/enable')) {
      currentUser = { ...currentUser, status: 'active' }
      return route.fulfill({ json: currentUser })
    }
    if (url.pathname === `/api/v1/users/${managedUser.id}/password`)
      return route.fulfill({ status: 204 })
    if (request.method() === 'POST') {
      createBody = request.postDataJSON()
      return route.fulfill({ status: 201, json: currentUser })
    }
    if (request.method() === 'PATCH') {
      updateBody = request.postDataJSON()
      currentUser = { ...currentUser, ...(updateBody as object) }
      return route.fulfill({ json: currentUser })
    }
    return route.fulfill({ status: 405 })
  })

  await page.goto('/identities')
  await expect(page.getByRole('heading', { name: 'Identities' })).toBeVisible()
  await page.getByRole('button', { name: 'Add user' }).click()
  await page.getByRole('textbox', { name: 'Email' }).fill('new@example.test')
  await page.getByRole('textbox', { name: 'Display name' }).fill('New User')
  await page
    .getByRole('textbox', { name: 'Temporary password' })
    .fill('temporary password')
  await page.getByRole('button', { name: 'Create user' }).last().click()
  await expect(page.getByRole('heading', { name: 'Create user' })).toHaveCount(
    0,
  )
  await expect(
    page.getByRole('textbox', { name: 'Temporary password' }),
  ).toHaveCount(0)
  expect(createBody).toEqual({
    email: 'new@example.test',
    display_name: 'New User',
    password: 'temporary password',
    identity_provider: 'local',
  })

  await page.getByRole('button', { name: 'Edit' }).click()
  await expect(
    page.getByRole('dialog', { name: 'Edit user' }).getByLabel('Email'),
  ).toHaveCount(0)
  await page
    .getByRole('textbox', { name: 'Display name' })
    .fill('Alice Updated')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(
    page.getByRole('dialog', { name: 'Edit user', exact: true }),
  ).not.toBeVisible()
  await expect(
    page.getByRole('table').getByText(currentUser.email),
  ).toBeVisible()
  expect(updateBody).toEqual({
    display_name: 'Alice Updated',
  })

  await page.getByRole('button', { name: 'Disable' }).click()
  await expect(
    page.getByText(/Grants and group memberships are retained/),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Disable user' }).click()
  await expect(page.getByRole('table').getByText('Disabled')).toBeVisible()
  await page.getByRole('button', { name: 'Enable' }).click()
  await expect(page.getByRole('table').getByText('Active')).toBeVisible()
  await page.getByRole('button', { name: 'Reset password' }).click()
  await page
    .getByRole('textbox', { name: 'New password' })
    .fill('replacement password')
  await page
    .getByRole('textbox', { name: 'Confirm password' })
    .fill('replacement password')
  const reset = page.waitForRequest(
    `**/api/v1/users/${managedUser.id}/password`,
  )
  await page.getByRole('button', { name: 'Reset password' }).last().click()
  const request = await reset
  expect(request.method()).toBe('POST')
  expect(request.postDataJSON()).toEqual({ password: 'replacement password' })
  await expect(
    page.getByRole('heading', { name: 'Reset password' }),
  ).toHaveCount(0)
  await expect(page.getByRole('textbox', { name: 'New password' })).toHaveCount(
    0,
  )
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  const deletion = page.getByRole('dialog', { name: 'Delete Alice Updated?' })
  await deletion
    .getByRole('button', { name: 'Delete user', exact: true })
    .click()
  await expect(deletion.getByRole('alert')).toBeVisible()
  expect(deleted).toBe(false)
  await page.keyboard.press('Escape')
  await expect(deletion).not.toBeVisible()
  const row = page.getByRole('row', { name: /Alice Updated/ })
  await expect(row.getByText('Deleting', { exact: true })).toBeVisible()
  await expect(
    row.getByRole('button', {
      name: /^(Edit|Enable|Disable|Reset password|Grant)$/,
    }),
  ).toHaveCount(0)
  await row.getByRole('button', { name: 'Delete', exact: true }).click()
  rejectDelete = false
  await deletion
    .getByRole('button', { name: 'Delete user', exact: true })
    .click()
  await expect(deletion).not.toBeVisible()
  await expect(page.getByRole('table').getByText('Alice Updated')).toHaveCount(
    0,
  )
})

test('withdraws the previous user page while filtering by status on the server', async ({
  page,
}) => {
  const active = {
    id: '11111111-1111-4111-8111-111111111111',
    display_name: 'Active user',
    email: 'active@example.test',
    identity_provider: 'local',
    status: 'active',
  }
  const disabled = {
    ...active,
    id: '22222222-2222-4222-8222-222222222222',
    display_name: 'Disabled user',
    email: 'disabled@example.test',
    status: 'disabled',
  }
  const next = Promise.withResolvers<void>()
  const searched = Promise.withResolvers<void>()
  let lastQuery = new URLSearchParams()
  await page.route('**/api/v1/users?*', async (route) => {
    const params = new URL(route.request().url()).searchParams
    lastQuery = params
    const filtered = params.get('status') === 'disabled'
    if (filtered) await next.promise
    if (params.get('search')) await searched.promise
    const items = filtered ? [disabled] : [active, disabled]
    await route.fulfill({
      json: { items, total: items.length, limit: 20, offset: 0 },
    })
  })
  await page.goto('/identities')
  const original = page.getByText('Active user', { exact: true })
  await expect(original).toBeVisible()
  await expect(page.getByText('Disabled user')).toBeVisible()
  await page.getByRole('combobox', { name: 'Status' }).click()
  await page.getByRole('option', { name: 'Disabled', exact: true }).click()
  try {
    await expect(page.getByText('Loading identities…')).toBeVisible()
    await expect(original).toHaveCount(0)
  } finally {
    next.resolve()
  }
  await expect(page.getByText('Disabled user', { exact: true })).toBeVisible()
  await expect(original).toHaveCount(0)
  await expect(page.getByText('Showing 1–1 of 1')).toBeVisible()
  const search = page.getByPlaceholder('Name, email, description…')
  await search.fill('dis')
  try {
    await expect(page.getByText('Loading identities…')).toBeVisible()
    await expect(search).toBeFocused()
    await page.keyboard.type('abled')
    await expect(search).toHaveValue('disabled')
  } finally {
    searched.resolve()
  }
  await expect
    .poll(() => Object.fromEntries(lastQuery))
    .toMatchObject({ search: 'disabled', status: 'disabled' })
  await expect(page.getByText('Disabled user', { exact: true })).toBeVisible()
  await expect(search).toBeFocused()
  await expect(search).toHaveValue('disabled')
})
