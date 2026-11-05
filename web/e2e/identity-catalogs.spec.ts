import { expect, test } from '@playwright/test'
import { mockSystemCapabilities } from './helpers/application'

test('group membership can select a user beyond the first public API page', async ({
  page,
}) => {
  await page.clock.install()
  const laterId = '11111111-1111-4111-8111-111111111111'
  const groupId = '22222222-2222-4222-8222-222222222222'
  const users = Array.from({ length: 101 }, (_, index) => ({
    id: index === 100 ? laterId : `user-${index}`,
    email: index === 100 ? 'later@example.test' : `user-${index}@example.test`,
    display_name: index === 100 ? 'Later user' : `User ${index}`,
    status: 'active',
    identity_provider: 'local',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }))
  let memberIds: string[] = []
  let created = false
  let rejectDirectory = false
  let directoryFailures = 0
  let rejectMembers = true
  let createRequests = 0
  let profile = { name: 'Operators', description: '' }
  const profiles: (typeof profile)[] = []
  const group = () => ({
    id: groupId,
    ...profile,
    member_ids: memberIds,
  })
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page, true)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: laterId,
        email: 'review@example.test',
        display_name: 'Review',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
        password_policy: { min_length: 12, max_length: 72 },
      },
    }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({ json: { items: [], total: 0 } }),
  )
  await page.route('**/api/v1/system/administrators', (route) =>
    route.fulfill({ json: [] }),
  )
  await page.route('**/api/v1/users?*', (route) => {
    const query = new URL(route.request().url()).searchParams
    const limit = Number(query.get('limit')),
      offset = Number(query.get('offset'))
    return route.fulfill({
      json: {
        items: users.slice(offset, offset + limit),
        total: users.length,
        limit,
        offset,
      },
    })
  })
  await page.route('**/api/v1/service-accounts?*', (route) =>
    route.fulfill({ json: { items: [], total: 0 } }),
  )
  await page.route('**/api/v1/groups?*', (route) => {
    if (rejectDirectory) {
      directoryFailures += 1
      return route.fulfill({
        status: 503,
        json: {
          title: 'Unavailable',
          status: 503,
          detail: 'Directory unavailable',
        },
      })
    }
    return route.fulfill({
      json: { items: created ? [group()] : [], total: created ? 1 : 0 },
    })
  })
  await page.route('**/api/v1/groups', (route) => {
    createRequests += 1
    profile = route.request().postDataJSON()
    profiles.push(profile)
    created = true
    return route.fulfill({ status: 201, json: group() })
  })
  await page.route(`**/api/v1/groups/${groupId}`, (route) => {
    profile = route.request().postDataJSON()
    profiles.push(profile)
    return route.fulfill({ json: group() })
  })
  await page.route(`**/api/v1/groups/${groupId}/members`, (route) => {
    if (rejectMembers) {
      rejectDirectory = true
      return route.fulfill({
        status: 503,
        json: {
          title: 'Unavailable',
          status: 503,
          detail: 'Membership unavailable',
        },
      })
    }
    memberIds = route.request().postDataJSON().user_ids
    return route.fulfill({ json: group() })
  })
  await page.goto('/identities')
  await page.getByRole('tab', { name: /Groups/ }).click()
  await page.getByRole('button', { name: 'Create group', exact: true }).click()
  const sheet = page.getByRole('dialog')
  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Operators')
  await sheet
    .getByRole('textbox', { name: 'Description', exact: true })
    .fill('DNS operations')
  await expect(sheet.getByRole('checkbox')).toHaveCount(0)
  const selector = sheet.getByRole('button', { name: /^Choose members/ })
  await selector.click()
  const search = sheet.getByRole('searchbox', { name: 'Search choose members' })
  await search.fill('later@example.test')
  await expect(sheet.getByRole('checkbox')).toHaveCount(1)
  await sheet.getByText('Later user · later@example.test · Local').click()
  await expect(
    sheet.getByRole('checkbox', { name: /Later user/ }),
  ).toBeChecked()
  await search.press('Escape')
  await expect(selector).toHaveAccessibleName('Choose members · 1 selected')
  await sheet.getByRole('button', { name: 'Create group', exact: true }).click()
  await expect.poll(() => directoryFailures).toBeGreaterThan(0)
  await page.clock.runFor(2_000)
  await expect(
    page.getByRole('heading', {
      name: 'Unable to continue',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(
    sheet.getByRole('textbox', { name: 'Name', exact: true }),
  ).toHaveValue('Operators')
  await expect(selector).toHaveAccessibleName('Choose members · 1 selected')
  await expect(
    sheet.getByRole('heading', { name: 'Edit group', exact: true }),
  ).toBeVisible()
  rejectDirectory = false
  await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')))
  await expect(
    page.getByRole('heading', {
      name: 'Identities',
      exact: true,
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(sheet.getByRole('alert')).toContainText('Request rejected')
  rejectMembers = false
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(createRequests).toBe(1)
  expect(memberIds).toEqual([laterId])
  expect(profiles).toEqual([
    { name: 'Operators', description: 'DNS operations' },
  ])

  await page
    .getByRole('tabpanel', { name: /^Groups/ })
    .getByRole('button', { name: 'Edit', exact: true })
    .click()
  await expect(
    sheet.getByRole('textbox', { name: 'Name', exact: true }),
  ).toHaveValue('Operators')
  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('DNS Operators')
  await sheet
    .getByRole('textbox', { name: 'Description', exact: true })
    .fill('Shared DNS operations')
  await selector.click()
  await search.fill('later@example.test')
  await expect(
    sheet.getByRole('checkbox', { name: /Later user/ }),
  ).toBeChecked()
  await sheet.getByText('Later user · later@example.test · Local').click()
  await search.press('Escape')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(memberIds).toEqual([])
  expect(profiles.at(-1)).toEqual({
    name: 'DNS Operators',
    description: 'Shared DNS operations',
  })
  await expect(
    page.getByRole('cell').filter({ hasText: 'DNS Operators' }),
  ).toBeVisible()
})

test('a user editor keeps its draft through directory and profile failures', async ({
  page,
}) => {
  await page.clock.install()
  let rejectDirectory = false
  let directoryFailures = 0
  let rejectUpdate = true
  let profile = {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'review@example.test',
    display_name: 'Review',
    identity_provider: 'local',
    status: 'active',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page, true)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: profile.id,
        email: profile.email,
        display_name: profile.display_name,
        identity_provider: 'local',
        enabled_identity_providers: ['local'],
        password_change_required: false,
        csrf_token: 'csrf',
        password_policy: { min_length: 12, max_length: 72 },
      },
    }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({ json: { items: [], total: 0 } }),
  )
  await page.route('**/api/v1/system/administrators', (route) =>
    route.fulfill({ json: [] }),
  )
  await page.route('**/api/v1/users?*', (route) => {
    if (rejectDirectory) {
      directoryFailures += 1
      return route.fulfill({
        status: 503,
        json: {
          title: 'Unavailable',
          status: 503,
          detail: 'Directory unavailable',
        },
      })
    }
    return route.fulfill({ json: { items: [profile], total: 1 } })
  })
  await page.route(`**/api/v1/users/${profile.id}`, (route) => {
    if (rejectUpdate) return route.abort('failed')
    expect(route.request().method()).toBe('PATCH')
    profile = { ...profile, ...route.request().postDataJSON() }
    return route.fulfill({ json: profile })
  })
  await page.goto('/identities')
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const sheet = page.getByRole('dialog', { name: 'Edit user' })
  await sheet
    .getByRole('textbox', { name: 'Display name' })
    .fill('Recovered profile')
  rejectDirectory = true
  await page.clock.runFor(16_000)
  await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')))
  await expect.poll(() => directoryFailures).toBeGreaterThan(0)
  await page.clock.runFor(2_000)
  await expect(
    page.getByRole('heading', {
      name: 'Unable to continue',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(
    sheet.getByRole('textbox', { name: 'Display name' }),
  ).toHaveValue('Recovered profile')
  rejectDirectory = false
  await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')))
  await expect(
    page.getByRole('heading', {
      name: 'Identities',
      exact: true,
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(
    sheet.getByRole('textbox', { name: 'Display name' }),
  ).toHaveValue('Recovered profile')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(
    sheet.getByRole('alert').filter({ hasText: 'Request rejected' }),
  ).toBeVisible()
  await expect(
    sheet.getByRole('textbox', { name: 'Display name' }),
  ).toHaveValue('Recovered profile')
  rejectUpdate = false
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  await expect(
    page.getByRole('row').filter({ hasText: 'Recovered profile' }),
  ).toBeVisible()
})

test('identity tab totals load without selecting each tab or relying on environment discovery', async ({
  page,
}) => {
  const accountId = '44444444-4444-4444-8444-444444444444'
  const reads = { users: 0, groups: 0, accounts: 0, grants: 0 }
  const accountSearches = new Set<string>()
  let releaseAccounts!: () => void
  const accountsPending = new Promise<void>((resolve) => {
    releaseAccounts = resolve
  })
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page, true)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: '11111111-1111-4111-8111-111111111111',
        email: 'review@example.test',
        display_name: 'Review',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
      },
    }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({ status: 503, json: { title: 'Unavailable', status: 503 } }),
  )
  await page.route('**/api/v1/environments/*/grants', (route) => {
    reads.grants++
    return route.fulfill({ json: [] })
  })
  await page.route('**/api/v1/system/administrators', (route) =>
    route.fulfill({ json: [] }),
  )
  for (const kind of ['users', 'groups'] as const)
    await page.route(`**/api/v1/${kind}?*`, (route) => {
      reads[kind]++
      return route.fulfill({
        json: { items: [], total: 0, limit: 100, offset: 0 },
      })
    })
  await page.route('**/api/v1/service-accounts?*', async (route) => {
    reads.accounts++
    await accountsPending
    const search =
      new URL(route.request().url()).searchParams.get('search') ?? ''
    accountSearches.add(search)
    const items = [
      {
        id: accountId,
        name: 'Automation',
        description: '',
        status: 'active',
        created_at: '2026-01-01T00:00:00Z',
      },
    ].filter(({ name }) => name.toLowerCase().includes(search.toLowerCase()))
    return route.fulfill({
      json: {
        items,
        total: items.length,
        limit: 100,
        offset: 0,
      },
    })
  })
  await page.goto('/identities')
  await expect(page.getByRole('heading', { name: 'Identities' })).toBeVisible()
  const usersTab = page.getByRole('tab', { name: /^Users/ })
  const panel = page.getByRole('tabpanel')
  await expect(panel).toHaveAccessibleName(/^Users/)
  await expect(usersTab).toHaveAttribute(
    'aria-controls',
    (await panel.getAttribute('id')) as string,
  )
  await expect.poll(() => reads.users).toBeGreaterThan(0)
  await expect.poll(() => reads.groups).toBeGreaterThan(0)
  await expect.poll(() => reads.accounts).toBeGreaterThan(0)
  await expect(page.getByRole('tab', { name: /^Groups/ })).toHaveText('Groups0')
  await expect(page.getByRole('tab', { name: /Service accounts/ })).toHaveText(
    'Service accounts',
  )
  await usersTab.focus()
  await usersTab.press('ArrowUp')
  await expect(usersTab).toBeFocused()
  await usersTab.press('End')
  try {
    await expect(
      page.getByRole('tab', { name: /Service accounts/ }),
    ).toBeFocused()
    await expect(panel.getByRole('status')).toHaveText('Loading identities…')
    await expect(page.getByRole('heading', { level: 1 })).toHaveCount(1)
    await expect(panel.getByRole('heading')).toHaveCount(0)
  } finally {
    releaseAccounts()
  }
  await expect(panel).toHaveAccessibleName(/Service accounts/)
  await expect(
    page.getByRole('row').filter({ hasText: 'Automation' }),
  ).toBeVisible()
  expect(accountSearches).toEqual(new Set(['']))
  expect(reads.grants).toBe(0)
  await expect(page.getByRole('tab', { name: /Service accounts/ })).toHaveText(
    'Service accounts1',
  )
  await expect(page.getByRole('tab', { name: /^Groups/ })).toHaveText('Groups0')
  await page.getByRole('tab', { name: /^Groups/ }).click()
  await expect(page.getByRole('tab', { name: /^Groups/ })).toHaveText('Groups0')
  await expect(
    page.getByRole('button', { name: 'Open session menu' }),
  ).toBeVisible()
  await expect(page).toHaveURL('/identities?tab=groups')
  await page.reload()
  await expect(page.getByRole('tab', { name: /^Groups/ })).toHaveAttribute(
    'aria-selected',
    'true',
  )
  await page.getByRole('tab', { name: /Service accounts/ }).click()
  await expect(
    page.getByRole('row').filter({ hasText: 'Automation' }),
  ).toBeVisible()
  await page.getByRole('tab', { name: /^Groups/ }).click()
  await page
    .getByRole('searchbox', { name: 'Search', exact: true })
    .fill('Other')
  await expect(page.getByRole('tab', { name: /Service accounts/ })).toHaveText(
    'Service accounts0',
  )
  expect(accountSearches).toEqual(new Set(['', 'Other']))
})
