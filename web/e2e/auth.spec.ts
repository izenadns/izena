import { expect, test } from '@playwright/test'
import {
  environmentId,
  mockApplicationReads,
  problem,
  session,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test('retries a failed standalone route without changing its destination', async ({
  page,
}) => {
  let unavailable = true
  await page.route('**/api/v1/session', (route) =>
    unavailable
      ? route.fulfill({ status: 503, json: problem(503) })
      : route.fulfill({ json: session }),
  )
  await page.route('**/api/v1/environments*', (route) =>
    route.fulfill({ json: { items: [], total: 0, limit: 50, offset: 0 } }),
  )
  await page.goto('/environments')
  await expect(
    page.getByRole('heading', { name: 'Izena could not start' }),
  ).toBeVisible()
  await expect(
    page.getByText(
      'The session service is unavailable (HTTP 503), so Izena cannot complete startup.',
      { exact: true },
    ),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: 'Try Again' })).toHaveCount(1)
  await expect(page.getByRole('link')).toHaveCount(0)
  await expect(page.getByRole('main')).toHaveCount(1)
  unavailable = false
  await page.getByRole('button', { name: 'Try Again' }).click()
  await expect(page).toHaveURL(/\/environments$/)
  await expect(
    page.getByRole('heading', { name: 'No environment access' }),
  ).toBeVisible()
  await expect(page.getByRole('main')).toHaveCount(1)
})

test('preserves an unauthenticated deep link through the Dex entry', async ({
  page,
}) => {
  // This test verifies the handoff to Dex, not the external login flow.
  // Stop at that boundary instead of reaching a developer's live issuer.
  await page.route('**/auth/login?*', (route) =>
    route.fulfill({
      contentType: 'text/html',
      body: '<main><h1>Dex login handoff</h1></main>',
    }),
  )
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      status: 401,
      contentType: 'application/problem+json',
      body: JSON.stringify(problem(401)),
    }),
  )

  await page.goto(`/environments/${environmentId}/access`)

  await expect(page).toHaveURL(/\/auth\/login\?return_to=.*access/)
})

test('keeps password-change-required sessions inside the gate', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ...session, password_change_required: true }),
    }),
  )

  await page.goto('/environments?tab=access')

  await expect(page).toHaveURL(/\/session\/password-change\?redirect=/)
  await expect(
    page.getByRole('heading', { name: 'Set a new password' }),
  ).toBeVisible()
  await expect(page.getByLabel('New password', { exact: true })).toBeVisible()
  await expect(
    page.getByLabel('Confirm password', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByText('Izena never stores the password or its hash.', {
      exact: false,
    }),
  ).toHaveCount(0)
})

test('shows a cross-field password validation error before submitting', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ...session,
        password_change_required: true,
        password_policy: { min_length: 16, max_length: 64 },
      }),
    }),
  )
  let passwordRequests = 0
  await page.route('**/api/v1/users/me/password', (route) => {
    passwordRequests += 1
    return route.fulfill({ status: 204 })
  })
  await page.goto('/session/password-change')
  await page.getByRole('textbox', { name: 'New password' }).fill('abcdefghijkl')
  await page
    .getByRole('textbox', { name: 'Confirm password' })
    .fill('abcdefghijkm')

  await expect(page.getByText('Passwords do not match.')).toBeVisible()
  const submit = page.getByRole('button', { name: 'Save new password' })
  await expect(submit).toBeDisabled()
  expect(passwordRequests).toBe(0)

  await page
    .getByRole('textbox', { name: 'Confirm password' })
    .fill('abcdefghijkl')
  await expect(page.getByText('Use at least 16 characters.')).toBeVisible()
  await expect(submit).toBeDisabled()
  await page
    .getByRole('textbox', { name: 'New password' })
    .fill('abcdefghijklmnop')
  await page
    .getByRole('textbox', { name: 'Confirm password' })
    .fill('abcdefghijklmnop')
  await expect(submit).toBeEnabled()
})

test('preserves the requested deep link after a successful password change', async ({
  page,
}) => {
  let passwordChanged = false
  await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ...session,
        password_change_required: !passwordChanged,
      }),
    }),
  )
  await page.route('**/api/v1/users/me/password', (route) => {
    passwordChanged = true
    return route.fulfill({ status: 204 })
  })
  await page.route(`**/api/v1/environments/${environmentId}`, (route) =>
    route.fulfill({
      json: {
        id: environmentId,
        name: 'Alpha',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    }),
  )
  const returnTo = `/environments/${environmentId}/access#details`
  await page.route(`**/api/v1/environments/${environmentId}/grants`, (route) =>
    route.fulfill({ json: [] }),
  )
  await page.goto(
    `/session/password-change?redirect=${encodeURIComponent(returnTo)}`,
  )
  await page.getByRole('textbox', { name: 'New password' }).fill('abcdefghijkl')
  await page
    .getByRole('textbox', { name: 'Confirm password' })
    .fill('abcdefghijkl')
  await page.getByRole('button', { name: 'Save new password' }).click()

  await expect(page).toHaveURL(`${returnTo}`)
  await expect(
    page.getByRole('heading', { name: 'Access', exact: true }),
  ).toBeVisible()
})

test('redirects a mounted shell when polling discovers the password gate', async ({
  page,
}) => {
  let passwordChangeRequired = false
  let sessionRequests = 0
  await mockEnvironmentCatalog(page, [{ id: environmentId, name: 'Alpha' }])
  await page.route('**/api/v1/session', (route) => {
    sessionRequests += 1
    return route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ...session,
        password_change_required: passwordChangeRequired,
      }),
    })
  })
  await page.route('**/api/v1/system/version', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        version: 'test',
        commit: 'test',
        build_date: '',
      }),
    }),
  )
  await page.clock.install()
  await page.goto('/')
  await expect(
    page.getByRole('heading', {
      name: 'No PowerDNS Authoritative connection configured',
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: /Environment.*Alpha/ }),
  ).toBeVisible()

  passwordChangeRequired = true
  await page.clock.fastForward(30_001)

  await expect.poll(() => sessionRequests).toBeGreaterThan(1)
  await expect(page).toHaveURL(/\/session\/password-change\?redirect=/)
  await expect(
    page.getByRole('heading', { name: 'Set a new password' }),
  ).toBeVisible()
})

test('keeps the password-change draft through a transient session failure', async ({
  page,
}) => {
  let unavailable = false
  await page.route('**/api/v1/session', (route) =>
    unavailable
      ? route.fulfill({
          status: 503,
          contentType: 'application/problem+json',
          body: JSON.stringify(problem(503)),
        })
      : route.fulfill({
          json: { ...session, password_change_required: true },
        }),
  )
  await page.clock.install()
  await page.goto('/session/password-change')
  await expect(
    page.getByRole('heading', { name: 'Set a new password' }),
  ).toBeVisible()
  await page.getByLabel('New password', { exact: true }).fill('draft-password')

  unavailable = true
  await page.clock.fastForward(31_100)

  const verification = page.getByRole('dialog', {
    name: 'Session could not be verified',
  })
  await expect(verification).toBeVisible()
  await expect(page).toHaveURL(/\/session\/password-change(?:\?.*)?$/)

  unavailable = false
  await verification
    .getByRole('button', { name: 'Retry session check' })
    .click()
  await expect(
    page.getByRole('heading', { name: 'Set a new password' }),
  ).toBeVisible()
  await expect(page.getByLabel('New password', { exact: true })).toHaveValue(
    'draft-password',
  )
})

test('shows revoked environment access when opening environment administration', async ({
  page,
}) => {
  let visibleEnvironments = [
    { id: environmentId, name: 'Alpha', role: 'viewer' },
  ]
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.route(`**/api/v1/environments/${environmentId}`, (route) =>
    route.fulfill({
      json: {
        id: environmentId,
        name: 'Alpha',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    }),
  )
  await page.route(
    (url) => new URL(url).pathname === '/api/v1/environments',
    (route) =>
      route.fulfill({
        json: {
          items: visibleEnvironments.map((environment) => ({
            ...environment,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          })),
          total: visibleEnvironments.length,
          limit: 50,
          offset: 0,
        },
      }),
  )
  await page.route(
    (url) =>
      new URL(url).pathname === `/api/v1/environments/${environmentId}/servers`,
    (route) =>
      route.fulfill({ json: { items: [], total: 0, limit: 100, offset: 0 } }),
  )

  await page.goto(`/environments/${environmentId}`)
  await expect(
    page.getByRole('heading', {
      name: 'No PowerDNS Authoritative connection configured',
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: /Environment.*Alpha/ }),
  ).toBeVisible()
  visibleEnvironments = []
  await page.getByRole('button', { name: /Environment.*Alpha/ }).click()
  await page.getByRole('link', { name: 'Manage environments' }).click()

  await expect(page).toHaveURL('/environments')
  await expect(
    page.getByRole('heading', { name: 'No environment access' }),
  ).toBeVisible()
})

test('routes to session-ended when logout finds an expired session', async ({
  page,
}) => {
  let logoutRequests = 0
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.route('**/auth/logout', (route) => {
    logoutRequests += 1
    return route.fulfill({
      status: 401,
      contentType: 'application/problem+json',
      body: JSON.stringify(problem(401)),
    })
  })
  await page.route('**/api/v1/system/version', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        version: 'test',
        commit: 'test',
        build_date: '',
      }),
    }),
  )

  await page.goto('/')
  await page.getByRole('button', { name: 'Open session menu' }).click()
  await page.getByRole('button', { name: 'Sign out' }).click()

  await expect(page).toHaveURL(/\/session\/ended\?reason=expired/)
  await expect(
    page.getByRole('heading', { name: 'Sign in again' }),
  ).toBeVisible()
  expect(logoutRequests).toBe(1)
})
