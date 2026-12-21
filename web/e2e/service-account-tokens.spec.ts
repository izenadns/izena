import { expect, test, type Page } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import {
  mockApplicationReads,
  mockEmptyDirectory,
  problem,
  session,
} from './helpers/application'
import { expectBlockedBackNavigation } from './helpers/navigation'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page, true))

async function tokenScenario(page: Page, existing = false) {
  const accountId = randomUUID(),
    tokenId = randomUUID()
  const receipt = {
    token: randomUUID(),
    client_id: randomUUID(),
    client_secret: randomUUID(),
    token_endpoint: 'https://dex.example.test/token',
  }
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
    listStatus: 200,
    disabled: false,
    deleted: false,
    rejectDelete: false,
    revoking: false,
    deletionAttempts: 0,
    issueGate: Promise.resolve(),
    listGate: Promise.resolve(),
    deleteGate: Promise.resolve(),
  }
  const tokenFields = {
    id: tokenId,
    service_account_id: accountId,
    name: 'ci-token',
    created_at: '2026-01-01T00:00:00Z',
  }
  const metadata = () => ({
    ...tokenFields,
    status: state.revoking
      ? 'revoking'
      : state.disabled
        ? 'disabled'
        : 'active',
    disabled_at:
      state.revoking || state.disabled ? '2026-01-02T00:00:00Z' : null,
  })
  await mockEmptyDirectory(page)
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
      if (route.request().method() === 'GET') {
        if (state.issued) await state.listGate
        if (state.listStatus !== 200)
          return route.fulfill({
            status: state.listStatus,
            json: problem(state.listStatus),
          })
        return route.fulfill({
          json: state.issued && !state.deleted ? [metadata()] : [],
        })
      }
      expect(route.request().method()).toBe('POST')
      expect(route.request().postDataJSON()).toEqual({ name: 'ci-token' })
      await state.issueGate
      state.issued = true
      return route.fulfill({
        status: 201,
        json: { ...tokenFields, ...receipt },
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
  const open = async () => {
    await page.getByRole('tab', { name: /Service accounts/ }).click()
    await page.getByRole('button', { name: 'Tokens', exact: true }).click()
  }
  const issue = async () => {
    await page.getByRole('textbox', { name: 'Token name' }).fill('ci-token')
    await page.getByRole('button', { name: 'Issue token', exact: true }).click()
  }
  const secretVisible = async () =>
    (await page.getByRole('dialog').textContent())?.includes(receipt.token) ??
    false
  return { account, state, receipt, open, issue, secretVisible }
}

test('shows a service-account token once and only lists metadata afterwards', async ({
  page,
}) => {
  const scenario = await tokenScenario(page)
  await page.goto('/identities')
  await scenario.open()
  const list = Promise.withResolvers<void>()
  scenario.state.listGate = list.promise
  const sheet = page.getByRole('dialog')
  const disable = sheet.getByRole('button', { name: 'Disable this token' })
  const acknowledge = sheet.getByRole('button', { name: 'I stored it' })
  try {
    await scenario.issue()
    await expect.poll(scenario.secretVisible).toBe(true)
    const displayed = await sheet.locator('pre').textContent()
    expect(
      Object.values(scenario.receipt).every((value) =>
        displayed?.includes(value),
      ),
    ).toBe(true)
    await expect(acknowledge).toBeEnabled()
    await expect(disable).toBeDisabled()
  } finally {
    list.resolve()
  }
  await expect(disable).toBeEnabled()
  await acknowledge.click()
  await expect(sheet).not.toBeVisible()
  await page.getByRole('button', { name: 'Tokens', exact: true }).click()
  await expect(sheet.getByText('ci-token', { exact: true })).toBeVisible()
  expect(await scenario.secretVisible()).toBe(false)
  await sheet.getByRole('button', { name: 'Disable', exact: true }).click()
  await expect(sheet.getByText('Disabled', { exact: true })).toBeVisible()
  await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  await expect(sheet.getByText('No token issued.')).toBeVisible()
  await sheet.getByRole('button', { name: 'Close', exact: true }).last().click()
  await expect(sheet).not.toBeVisible()
})

test('token list failures block changes and lost access preserves only the receipt', async ({
  page,
}) => {
  await page.clock.install()
  const scenario = await tokenScenario(page)
  scenario.state.listStatus = 503
  await page.goto('/identities')
  await scenario.open()
  const refresh = page.getByRole('button', { name: 'Refresh tokens' })
  await expect(refresh).toBeVisible()
  await expect(page.getByRole('textbox', { name: 'Token name' })).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Issue token' })).toBeDisabled()
  scenario.state.listStatus = 200
  await refresh.click()
  await expect(page.getByText('No token issued.')).toBeVisible()
  await page.getByRole('textbox', { name: 'Token name' }).fill('a'.repeat(129))
  await expect(page.getByRole('button', { name: 'Issue token' })).toBeDisabled()
  scenario.state.listStatus = 503
  await scenario.issue()
  await expect.poll(scenario.secretVisible).toBe(true)
  const disable = page.getByRole('button', { name: 'Disable this token' })
  await expect(refresh).toBeVisible()
  await expect(disable).toBeDisabled()
  scenario.state.listStatus = 200
  await refresh.click()
  await expect(disable).toBeEnabled()
  await page.route('**/api/v1/system/capabilities', (route) =>
    route.fulfill({ json: { is_system_admin: false } }),
  )
  scenario.state.listStatus = 403
  await page.clock.fastForward(31_000)
  await expect(disable).toBeDisabled()
  await expect(refresh).toHaveCount(0)
  await expect(page.getByText('ci-token', { exact: true })).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Delete', exact: true }),
  ).toHaveCount(0)
  await expect.poll(scenario.secretVisible).toBe(true)
  await page.getByRole('button', { name: 'I stored it' }).click()
  await expect(
    page.getByText('Identity administration is restricted'),
  ).toBeVisible()
  await expect(page.locator('pre')).toHaveCount(0)
  expect(scenario.state.disabled).toBe(false)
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
  await expect(page.getByText('No direct grant')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Grant' })).toHaveCount(0)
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
  await page.keyboard.press('Escape')
  let deleted = false
  await page.route(
    `**/api/v1/service-accounts/${scenario.account.id}`,
    (route) => {
      expect(route.request().method()).toBe('DELETE')
      deleted = true
      return route.fulfill({ status: 204 })
    },
  )
  await page.route(
    (url) => url.pathname === '/api/v1/service-accounts',
    (route) =>
      deleted
        ? route.fulfill({ json: { items: [], total: 0, limit: 20, offset: 0 } })
        : route.fallback(),
  )
  await row.getByRole('button', { name: 'Delete', exact: true }).click()
  await page
    .getByRole('button', { name: 'Delete service account', exact: true })
    .click()
  await expect(row).toHaveCount(0)
  expect(deleted).toBe(true)
})

test('retains a pending token when another tab changes the signed-in user', async ({
  page,
}) => {
  await page.clock.install()
  const scenario = await tokenScenario(page)
  const issue = Promise.withResolvers<void>()
  scenario.state.issueGate = issue.promise
  let userChanged = false
  let unavailable = false
  let failedReads = 0
  await page.route('**/api/v1/session', (route) => {
    if (unavailable) {
      failedReads++
      return route.fulfill({ status: 503, json: problem(503) })
    }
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
  const sheet = page.getByRole('dialog')
  const warning = sheet
    .getByRole('alert')
    .filter({ hasText: /Your session changed/ })
  try {
    await scenario.issue()
    await expect(
      sheet.getByRole('button', { name: 'Close', exact: true, disabled: true }),
    ).toHaveCount(2)

    userChanged = true
    await page.clock.fastForward(31_000)
    await expect(warning).toBeVisible()
    await expect(page).toHaveURL('/identities?tab=service-accounts')
    await expect(sheet).toBeVisible()
    await expect(page.locator('[inert] main')).toHaveCount(1)

    // A later failed passive poll must not re-enable the previous user's page.
    unavailable = true
    await page.clock.fastForward(31_000)
    await expect.poll(() => failedReads).toBeGreaterThan(0)
    await page.clock.fastForward(2_000)
    await expect.poll(() => failedReads).toBeGreaterThan(1)
    await expect(page.locator('[inert] main')).toHaveCount(1)
    unavailable = false
  } finally {
    issue.resolve()
  }
  await expect.poll(scenario.secretVisible).toBe(true)
  await expect(warning).toBeVisible()
  await expect(
    sheet.getByRole('button', { name: 'Disable this token' }),
  ).toBeDisabled()
  await expect(
    sheet.getByRole('button', { name: 'Delete', exact: true }),
  ).toHaveCount(0)
  expect(scenario.state.deletionAttempts).toBe(0)
  const reloaded = page.waitForEvent('load')
  await sheet.getByRole('button', { name: 'I stored it' }).click()
  await reloaded
  await expect(
    page.getByRole('heading', { name: 'Set a new password', exact: true }),
  ).toBeVisible()
  await expect(page.locator('pre')).toHaveCount(0)
})

test('dismisses an open token deletion confirmation on account change', async ({
  page,
}) => {
  await page.clock.install()
  const scenario = await tokenScenario(page)
  await page.goto('/identities')
  await scenario.open()
  await scenario.issue()
  await expect.poll(scenario.secretVisible).toBe(true)
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Delete', exact: true })
    .click()
  const confirm = page.getByRole('button', {
    name: 'Delete token',
    exact: true,
  })
  await expect(confirm).toBeEnabled()
  const replacement = {
    ...session,
    user_id: randomUUID(),
    csrf_token: randomUUID(),
  }
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: replacement,
    }),
  )
  await page.clock.fastForward(31_000)
  await expect(confirm).not.toBeVisible()
  await expect.poll(scenario.secretVisible).toBe(true)
  await expect(page.getByRole('button', { name: 'I stored it' })).toBeEnabled()
  expect(scenario.state.deletionAttempts).toBe(0)
  expect(scenario.state.disabled).toBe(false)
})

test('blocks dismissal and navigation until a pending credential is acknowledged', async ({
  page,
}) => {
  const scenario = await tokenScenario(page)
  const issue = Promise.withResolvers<void>()
  scenario.state.issueGate = issue.promise
  await page.goto('/')
  await page.getByRole('link', { name: /Identities/ }).click()
  await scenario.open()
  const sheet = page.getByRole('dialog')
  try {
    await scenario.issue()
    await expect(
      sheet.getByRole('button', { name: 'Close', exact: true, disabled: true }),
    ).toHaveCount(2)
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
  } finally {
    issue.resolve()
  }
  await expect.poll(scenario.secretVisible).toBe(true)
  await page.keyboard.press('Escape')
  await page.mouse.click(4, 100)
  await expectBlockedBackNavigation(page)
  await expect(page).toHaveURL('/identities?tab=service-accounts')
  expect(await scenario.secretVisible()).toBe(true)
  await sheet.getByRole('button', { name: 'I stored it' }).click()
  await expect(sheet).not.toBeVisible()
  await page.getByRole('link', { name: /Overview/ }).click()
  await expect(page).toHaveURL('/')
})

test('keeps the receipt after a failed deletion and releases navigation on retry', async ({
  page,
}) => {
  const scenario = await tokenScenario(page)
  await page.goto('/identities')
  await scenario.open()
  await scenario.issue()
  const sheet = page.getByRole('dialog')
  await expect.poll(scenario.secretVisible).toBe(true)
  scenario.state.rejectDelete = true
  await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  await expect(
    page
      .getByRole('dialog', { name: 'Delete ci-token?' })
      .getByText('Token service unavailable.'),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Cancel', exact: true }).click()
  expect(await scenario.secretVisible()).toBe(true)
  scenario.state.rejectDelete = false
  await sheet.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  await expect(sheet.getByRole('textbox', { name: 'Token name' })).toBeVisible()
  await sheet.getByRole('button', { name: 'Close', exact: true }).last().click()
  expect(scenario.state.deletionAttempts).toBe(2)
  await expect(sheet).not.toBeVisible()
  await page.getByRole('link', { name: /Overview/ }).click()
  await expect(page).toHaveURL('/')
})

test('keeps token deletion confirmation open until a failed request settles', async ({
  page,
}) => {
  const scenario = await tokenScenario(page, true)
  const deletion = Promise.withResolvers<void>()
  scenario.state.deleteGate = deletion.promise
  scenario.state.rejectDelete = true
  await page.goto('/identities')
  await scenario.open()
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByRole('button', { name: 'Delete token', exact: true }).click()
  try {
    await expect(page.getByRole('button', { name: 'Deleting…' })).toBeDisabled()
    await page.keyboard.press('Escape')
    await expect(
      page.getByRole('heading', { name: 'Delete ci-token?' }),
    ).toBeVisible()
  } finally {
    deletion.resolve()
  }
  await expect(
    page
      .getByRole('dialog', { name: 'Delete ci-token?' })
      .getByText('Token service unavailable.'),
  ).toBeVisible()
  expect(scenario.state.deletionAttempts).toBe(1)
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
