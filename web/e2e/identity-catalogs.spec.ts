import { randomUUID } from 'node:crypto'
import { expect, test } from '@playwright/test'
import {
  mockApplicationReads,
  mockEmptyDirectory,
  problem,
} from './helpers/application'

test.beforeEach(async ({ page }) => {
  await mockApplicationReads(page, true)
  await mockEmptyDirectory(page)
})

function directoryUser(displayName: string, email: string) {
  return {
    id: randomUUID(),
    email,
    display_name: displayName,
    status: 'active',
    identity_provider: 'local',
    must_change_password: false,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
}

for (const viewport of [
  { width: 375, height: 667 },
  { width: 1280, height: 900 },
]) {
  test.describe(`member selection at ${viewport.width}px`, () => {
    const touch = viewport.width === 375
    test.use({ viewport, hasTouch: touch })
    test('keeps long options in view and returns focus to the selector on Escape', async ({
      page,
    }) => {
      const users = [
        directoryUser('long'.repeat(50), 'long@example.test'),
        directoryUser('Review', 'review@example.test'),
      ]
      await page.route('**/api/v1/users?*', (route) =>
        route.fulfill({
          json: { items: users, total: users.length, limit: 100, offset: 0 },
        }),
      )
      await page.goto('/identities?tab=groups')
      await page
        .getByRole('button', { name: 'Create group', exact: true })
        .click()
      const sheet = page.getByRole('dialog')
      await sheet
        .getByRole('textbox', { name: 'Name', exact: true })
        .fill('Operators')
      const trigger = sheet.getByRole('button', { name: /^Choose members/ })
      await trigger.click()
      const popup = sheet.locator('div[aria-label="Choose members"]')
      await expect(popup).toBeInViewport({ ratio: 1 })
      const bounds = (await popup.boundingBox())!
      const anchor = (await trigger.boundingBox())!
      expect(Math.abs(bounds.x - anchor.x)).toBeLessThanOrEqual(1)
      expect(Math.abs(bounds.width - anchor.width)).toBeLessThanOrEqual(1)
      const longRow = popup
        .locator('label')
        .filter({ hasText: 'long@example.test' })
      expect(
        await longRow.evaluate((row) => row.scrollWidth <= row.clientWidth),
      ).toBe(true)
      const search = popup.getByRole('searchbox')
      await search.fill('review')
      await expect(longRow).toHaveCount(0)
      const choice = popup.getByRole('checkbox', { name: /Review/ })
      const text = popup.getByText('Review · review@example.test · Local')
      if (touch) await text.tap()
      else await text.click()
      await expect(choice).toBeChecked()
      await expect(choice).toBeFocused()
      const row = popup
        .locator('label')
        .filter({ hasText: 'review@example.test' })
      const box = (await row.boundingBox())!
      const position = { x: box.width - 3, y: box.height / 2 }
      if (touch) await row.tap({ position })
      else await row.click({ position })
      await expect(choice).not.toBeChecked()
      await choice.press('Space')
      await expect(choice).toBeChecked()
      await search.press('Enter')
      await expect(
        sheet.getByRole('button', { name: 'Create group', exact: true }),
      ).toBeEnabled()
      await search.press('Escape')
      await expect(popup).not.toBeVisible()
      await expect(trigger).toBeFocused()
      await expect(trigger).toHaveAccessibleName('Choose members · 1 selected')
      await trigger.press('Enter')
      await expect(choice).toBeChecked()
      await sheet.getByRole('heading', { name: 'Create group' }).click()
      await expect(popup).not.toBeVisible()
    })
  })
}

test('group membership can select a user beyond the first public API page', async ({
  page,
}) => {
  await page.clock.install()
  const groupId = randomUUID()
  const later = directoryUser('Later user', 'later@example.test')
  const users = Array.from({ length: 100 }, (_, index) =>
    directoryUser(`User ${index}`, `user-${index}@example.test`),
  )
  users.push(later)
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
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  })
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
  await page.route('**/api/v1/groups?*', (route) => {
    if (rejectDirectory) {
      directoryFailures += 1
      return route.fulfill({
        status: 503,
        json: problem(503, 'Directory unavailable'),
      })
    }
    return route.fulfill({
      json: {
        items: created ? [group()] : [],
        total: created ? 1 : 0,
        limit: 100,
        offset: 0,
      },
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
        json: problem(503, 'Membership unavailable'),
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
    .fill('Team operations')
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
  expect(memberIds).toEqual([later.id])
  expect(profiles).toEqual([
    { name: 'Operators', description: 'Team operations' },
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
    .fill('Incident operators')
  await sheet
    .getByRole('textbox', { name: 'Description', exact: true })
    .fill('Shared incident response')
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
    name: 'Incident operators',
    description: 'Shared incident response',
  })
  await expect(
    page.getByRole('cell').filter({ hasText: 'Incident operators' }),
  ).toBeVisible()
})

test('a user editor keeps its draft through directory and profile failures', async ({
  page,
}) => {
  await page.clock.install()
  let rejectDirectory = false
  let directoryFailures = 0
  let rejectUpdate = true
  let profile = directoryUser('Review', 'review@example.test')
  await page.route('**/api/v1/users?*', (route) => {
    if (rejectDirectory) {
      directoryFailures += 1
      return route.fulfill({
        status: 503,
        json: problem(503, 'Directory unavailable'),
      })
    }
    return route.fulfill({
      json: { items: [profile], total: 1, limit: 100, offset: 0 },
    })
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

test('identity tab totals load without selecting each tab', async ({
  page,
}) => {
  const accountId = '44444444-4444-4444-8444-444444444444'
  const reads = { users: 0, groups: 0, accounts: 0, grants: 0 }
  const accountSearches = new Set<string>()
  const accountsPending = Promise.withResolvers<void>()
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({
      status: 503,
      json: problem(503, 'Environments unavailable'),
    }),
  )
  await page.route('**/api/v1/environments/*/grants', (route) => {
    reads.grants++
    return route.fulfill({ json: [] })
  })
  for (const kind of ['users', 'groups'] as const)
    await page.route(`**/api/v1/${kind}?*`, (route) => {
      reads[kind]++
      return route.fulfill({
        json: { items: [], total: 0, limit: 100, offset: 0 },
      })
    })
  await page.route('**/api/v1/service-accounts?*', async (route) => {
    reads.accounts++
    await accountsPending.promise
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
        updated_at: '2026-01-01T00:00:00Z',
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
    accountsPending.resolve()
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
