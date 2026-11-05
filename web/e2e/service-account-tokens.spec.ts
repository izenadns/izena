import { expect, test, type Page } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import {
  environmentId,
  mockApplicationReads,
  problem,
  session,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { expectBlockedBackNavigation } from './helpers/navigation'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page, true))

async function tokenScenario(page: Page, existing = false) {
  const accountId = randomUUID(),
    tokenId = randomUUID(),
    token = randomUUID()
  const clientSecret = randomUUID()
  const account = {
    id: accountId,
    name: 'ci-deploy',
    description: 'CI deployment account',
    status: 'active',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    disabled_at: null as string | null,
  }
  const state = {
    issued: existing,
    disabled: false,
    deleted: false,
    rejectDelete: false,
    revoking: false,
    deletionAttempts: 0,
    issueGate: Promise.resolve(),
    deleteGate: Promise.resolve(),
  }
  const metadata = () => ({
    id: tokenId,
    service_account_id: accountId,
    name: 'ci-token',
    created_at: '2026-01-01T00:00:00Z',
    status: state.revoking
      ? 'revoking'
      : state.disabled
        ? 'disabled'
        : 'active',
    disabled_at:
      state.revoking || state.disabled ? '2026-01-02T00:00:00Z' : null,
  })
  const environment = { id: environmentId, name: 'Alpha', role: 'owner' }
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        ...session,
      },
    }),
  )
  await page.route('**/api/v1/users*', (route) =>
    route.fulfill({ json: { items: [], total: 0, limit: 100, offset: 0 } }),
  )
  await page.route('**/api/v1/groups*', (route) =>
    route.fulfill({ json: { items: [], total: 0, limit: 100, offset: 0 } }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/environments',
    (route) =>
      route.fulfill({
        json: { items: [environment], total: 1, limit: 100, offset: 0 },
      }),
  )
  await page.route(
    (url) => url.pathname === '/api/v1/service-accounts',
    (route) =>
      route.fulfill({
        json: { items: [account], total: 1, limit: 20, offset: 0 },
      }),
  )
  await page.route(
    `**/api/v1/service-accounts/${accountId}/tokens`,
    async (route) => {
      if (route.request().method() === 'GET')
        return route.fulfill({
          json: state.issued && !state.deleted ? [metadata()] : [],
        })
      await state.issueGate
      state.issued = true
      return route.fulfill({
        status: 201,
        json: {
          ...metadata(),
          token,
          client_id: tokenId,
          client_secret: clientSecret,
          token_endpoint: 'https://dex.example.test/token',
        },
      })
    },
  )
  await page.route(
    `**/api/v1/service-accounts/${accountId}/tokens/${tokenId}/disable`,
    (route) => {
      state.disabled = true
      return route.fulfill({ json: metadata() })
    },
  )
  await page.route(
    `**/api/v1/service-accounts/${accountId}/tokens/${tokenId}`,
    async (route) => {
      expect(route.request().method()).toBe('DELETE')
      state.deletionAttempts++
      await state.deleteGate
      if (state.rejectDelete) {
        state.revoking = true
        return route.fulfill({
          status: 503,
          json: { ...problem(503), detail: 'Token service unavailable.' },
        })
      }
      state.deleted = true
      return route.fulfill({ status: 204 })
    },
  )
  await page.route(
    `**/api/v1/service-accounts/${accountId}/disable`,
    (route) => {
      account.status = 'disabled'
      account.disabled_at = '2026-01-02T00:00:00Z'
      state.disabled = true
      return route.fulfill({ json: account })
    },
  )
  await page.route('**/api/v1/system/version', (route) =>
    route.fulfill({
      json: { version: 'test', commit: 'test', build_date: '' },
    }),
  )
  const open = async () => {
    await page.getByRole('tab', { name: /Service accounts/ }).click()
    await page.getByRole('button', { name: 'Tokens', exact: true }).click()
  }
  const issue = async () => {
    await page.getByRole('textbox', { name: 'Token name' }).fill('ci-token')
    await page.getByRole('button', { name: 'Issue token', exact: true }).click()
  }
  const secretVisible = async () =>
    (await page.getByRole('dialog').textContent())?.includes(token) ?? false
  return { account, state, token, clientSecret, open, issue, secretVisible }
}

test('shows a service-account token once and only lists metadata afterwards', async ({
  page,
}) => {
  const scenario = await tokenScenario(page)
  await page.goto('/identities')
  await scenario.open()
  await scenario.issue()
  await expect.poll(scenario.secretVisible).toBe(true)
  const sheet = page.getByRole('dialog')
  expect(
    (await sheet.locator('pre').textContent())?.includes(scenario.clientSecret),
  ).toBe(true)
  await page.getByRole('button', { name: 'I stored it' }).click()
  await expect(sheet).not.toBeVisible()
  await page.getByRole('button', { name: 'Tokens', exact: true }).click()
  await expect(sheet.getByText('ci-token', { exact: true })).toBeVisible()
  expect(await scenario.secretVisible()).toBe(false)
  await sheet.getByRole('button', { name: 'Disable', exact: true }).click()
  await expect(sheet.getByText('Disabled', { exact: true })).toBeVisible()
  await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  await expect(sheet.getByText('No token issued.')).toBeVisible()
  await sheet
    .getByRole('button', { name: 'Close', exact: true })
    .filter({ hasNotText: 'ESC' })
    .click()
  await page.getByRole('button', { name: 'Disable', exact: true }).click()
  await page
    .getByRole('button', { name: 'Disable account', exact: true })
    .click()
  await expect(page.getByRole('table').getByText('Disabled')).toBeVisible()
})

test('disabled service accounts expose existing tokens without offering issuance', async ({
  page,
}) => {
  const scenario = await tokenScenario(page, true)
  await page.goto('/identities')
  await page.getByRole('tab', { name: /Service accounts/ }).click()
  await page.getByRole('button', { name: 'Disable', exact: true }).click()
  await page
    .getByRole('button', { name: 'Disable account', exact: true })
    .click()
  await expect(page.getByRole('table').getByText('Disabled')).toBeVisible()
  await scenario.open()
  const sheet = page.getByRole('dialog')
  await expect(sheet.getByText('ci-token', { exact: true })).toBeVisible()
  await expect(
    sheet.getByRole('textbox', { name: 'Token name', exact: true }),
  ).toHaveCount(0)
  await expect(
    sheet.getByRole('button', { name: 'Issue token', exact: true }),
  ).toHaveCount(0)
  await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  await expect(sheet.getByText('No token issued.')).toBeVisible()
})

test('a deleting service account can retry deletion and inspect existing tokens', async ({
  page,
}) => {
  const scenario = await tokenScenario(page, true)
  scenario.account.status = 'deleting'
  await page.goto('/identities?tab=service-accounts')
  const row = page.getByRole('row', { name: /ci-deploy/ })
  await expect(row.getByText('Deleting', { exact: true })).toBeVisible()
  await expect(
    row.getByRole('button', { name: /^(Edit|Enable|Disable|Grant)$/ }),
  ).toHaveCount(0)
  await expect(
    row.getByRole('button', { name: 'Delete', exact: true }),
  ).toBeEnabled()
  await row.getByRole('button', { name: 'Tokens', exact: true }).click()
  const sheet = page.getByRole('dialog')
  await expect(sheet.getByText('ci-token', { exact: true })).toBeVisible()
  await expect(sheet.getByRole('button', { name: 'Issue token' })).toHaveCount(
    0,
  )
})

test('retains a pending token when another tab changes the signed-in user', async ({
  page,
}) => {
  await page.clock.install()
  const scenario = await tokenScenario(page)
  let releaseIssue = () => {}
  scenario.state.issueGate = new Promise<void>((resolve) => {
    releaseIssue = resolve
  })
  let userChanged = false
  let unavailable = false
  let failedReads = 0
  let changedReads = 0
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route('**/api/v1/session', (route) => {
    if (unavailable) {
      failedReads++
      return route.fulfill({ status: 503, json: problem(503) })
    }
    if (userChanged) changedReads++
    return route.fulfill({
      json: {
        ...session,
        user_id: userChanged
          ? '22222222-2222-4222-8222-222222222222'
          : session.user_id,
        csrf_token: userChanged ? 'new-csrf' : session.csrf_token,
        password_change_required: userChanged,
      },
    })
  })
  await page.goto('/identities')
  await scenario.open()
  await scenario.issue()
  const sheet = page.getByRole('dialog')
  await expect(
    sheet
      .getByRole('button', { name: 'Close', exact: true })
      .filter({ hasNotText: 'ESC' }),
  ).toBeDisabled()

  userChanged = true
  await page.clock.fastForward(31_000)
  await expect.poll(() => changedReads).toBeGreaterThan(0)
  await expect(page).toHaveURL('/identities?tab=service-accounts')
  await expect(sheet).toBeVisible()
  await expect
    .poll(() =>
      page.locator('main').evaluate((main) => !!main.closest('[inert]')),
    )
    .toBe(true)

  // A later failed passive poll must not re-enable the previous user's page.
  unavailable = true
  await page.clock.fastForward(31_000)
  await expect.poll(() => failedReads).toBeGreaterThan(0)
  await page.clock.fastForward(2_000)
  await expect.poll(() => failedReads).toBeGreaterThan(1)
  await expect
    .poll(() =>
      page.locator('main').evaluate((main) => !!main.closest('[inert]')),
    )
    .toBe(true)
  unavailable = false

  releaseIssue()
  await expect.poll(scenario.secretVisible).toBe(true)
  const reloaded = page.waitForEvent('load')
  await sheet.getByRole('button', { name: 'I stored it' }).click()
  await reloaded
  await expect(
    page.getByRole('heading', { name: 'Set a new password', exact: true }),
  ).toBeVisible()
  await expect(page.locator('pre')).toHaveCount(0)
})

for (const resolution of ['acknowledge', 'delete'] as const) {
  test(`retains a pending and unacknowledged token across dismissal and navigation attempts: ${resolution}`, async ({
    page,
  }) => {
    const scenario = await tokenScenario(page)
    let releaseIssue = () => {}
    scenario.state.issueGate = new Promise<void>((resolve) => {
      releaseIssue = resolve
    })
    await page.goto('/')
    await page.getByRole('link', { name: /Identities/ }).click()
    await scenario.open()
    await scenario.issue()
    const sheet = page.getByRole('dialog')
    await expect(
      sheet
        .getByRole('button', { name: 'Close', exact: true })
        .filter({ hasNotText: 'ESC' }),
    ).toBeDisabled()
    await expect(
      sheet
        .getByRole('button', { name: 'Close', exact: true })
        .filter({ hasText: 'ESC' }),
    ).toBeDisabled()
    await page.keyboard.press('Escape')
    await page.mouse.click(4, 100)
    let unloadWarnings = 0
    page.on('dialog', async (warning) => {
      expect(warning.type()).toBe('beforeunload')
      unloadWarnings++
      await warning.dismiss()
    })
    await page.evaluate(() => window.location.reload())
    await expect.poll(() => unloadWarnings).toBeGreaterThan(0)
    await expectBlockedBackNavigation(page)
    await expect(page).toHaveURL('/identities?tab=service-accounts')
    await expect(sheet).toBeVisible()
    releaseIssue()
    await expect.poll(scenario.secretVisible).toBe(true)
    await page.keyboard.press('Escape')
    await page.mouse.click(4, 100)
    await expectBlockedBackNavigation(page)
    await expect(page).toHaveURL('/identities?tab=service-accounts')
    expect(await scenario.secretVisible()).toBe(true)
    if (resolution === 'acknowledge')
      await page.getByRole('button', { name: 'I stored it' }).click()
    else {
      scenario.state.rejectDelete = true
      await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
      await page
        .getByRole('button', { name: 'Delete token', exact: true })
        .click()
      await expect(
        page
          .getByRole('dialog', { name: 'Delete ci-token?' })
          .getByText('Token service unavailable.'),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Cancel', exact: true }).click()
      expect(await scenario.secretVisible()).toBe(true)
      scenario.state.rejectDelete = false
      await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
      await page
        .getByRole('button', { name: 'Delete token', exact: true })
        .click()
      await expect(
        sheet.getByRole('textbox', { name: 'Token name' }),
      ).toBeVisible()
      await sheet
        .getByRole('button', { name: 'Close', exact: true })
        .filter({ hasNotText: 'ESC' })
        .click()
      expect(scenario.state.deletionAttempts).toBe(2)
    }
    await expect(sheet).not.toBeVisible()
    await page.getByRole('link', { name: /Overview/ }).click()
    await expect(page).toHaveURL('/')
  })
}

test('keeps token deletion confirmation open until a failed request settles', async ({
  page,
}) => {
  const scenario = await tokenScenario(page, true)
  let releaseDelete = () => {}
  scenario.state.deleteGate = new Promise<void>((resolve) => {
    releaseDelete = resolve
  })
  scenario.state.rejectDelete = true
  await page.goto('/identities')
  await scenario.open()
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Deleting…' })).toBeDisabled()
  await page.keyboard.press('Escape')
  await expect(
    page.getByRole('heading', { name: 'Delete ci-token?' }),
  ).toBeVisible()
  releaseDelete()
  await expect(
    page
      .getByRole('dialog', { name: 'Delete ci-token?' })
      .getByText('Token service unavailable.'),
  ).toBeVisible()
  expect(scenario.state.deleted).toBe(false)
  await page.keyboard.press('Escape')
  const sheet = page.getByRole('dialog', { name: 'Tokens · ci-deploy' })
  await expect(sheet.getByText('Revoking', { exact: true })).toBeVisible()
  await expect(
    sheet.getByRole('button', { name: /^(Enable|Disable)$/ }),
  ).toHaveCount(0)
  scenario.state.rejectDelete = false
  await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  await expect(sheet.getByText('No token issued.')).toBeVisible()
  await expect(
    page.getByRole('heading', {
      name: 'Token update failed',
      includeHidden: true,
    }),
  ).toHaveCount(0)
})
