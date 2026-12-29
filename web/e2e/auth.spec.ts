import { product } from './helpers/product'
import { expect, test } from '@playwright/test'
import {
  applicationName,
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
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: [] }),
  )
  await page.goto('/tokens')
  await expect(
    page.getByRole('heading', { name: `${applicationName} could not start` }),
  ).toBeVisible()
  await expect(page.getByRole('main')).toHaveCount(1)
  await expect(page.getByRole('alert')).toContainText(
    `The session service is unavailable (HTTP 503), so ${applicationName} cannot complete startup.`,
  )
  await expect(page.getByRole('button')).toHaveCount(1)
  await expect(page.getByRole('link')).toHaveCount(0)
  unavailable = false
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page).toHaveURL('/tokens')
  await expect(
    page.getByRole('heading', { name: 'Personal tokens' }),
  ).toBeVisible()
  await expect(page).toHaveTitle(`Personal tokens – ${applicationName}`)
  await expect(page.locator('head title')).toHaveCount(1)
  await expect(page.getByRole('main')).toHaveCount(1)
})

test('preserves an unauthenticated deep link through the Dex entry', async ({
  page,
}) => {
  // Stop at the Dex handoff so the test cannot reach a developer's live issuer.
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

  const destination = '/identities?tab=groups'
  await page.goto(destination)

  await expect(page).toHaveURL(
    '/auth/login?return_to=' + encodeURIComponent(destination),
  )
})

test('returns to the requested page after a mandatory password change', async ({
  page,
}) => {
  let changed = false
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        ...session,
        password_change_required: !changed,
        password_policy: { min_length: 16, max_length: 64 },
      },
    }),
  )
  const saving = Promise.withResolvers<void>()
  await page.route('**/api/v1/users/me/password', async (route) => {
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({
      new_password: 'abcdefghijklmnop',
    })
    await saving.promise
    changed = true
    return route.fulfill({ status: 204 })
  })
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: [] }),
  )
  const destination = '/tokens?q=report#details'
  await page.goto(destination)
  await expect(page).toHaveURL(
    '/session/password-change?redirect=' + encodeURIComponent(destination),
  )
  await expect(
    page.getByRole('heading', { name: 'Set a new password' }),
  ).toBeVisible()
  const password = page.getByLabel('New password', { exact: true })
  const confirm = page.getByLabel('Confirm password', { exact: true })
  await password.fill('abcdefghijkl')
  const submit = page.getByRole('button', { name: 'Save new password' })
  await confirm.fill('abcdefghijkm')
  await expect(page.getByText('Passwords do not match.')).toBeVisible()
  await expect(submit).toBeDisabled()
  expect(changed).toBe(false)
  await confirm.fill('abcdefghijkl')
  await expect(page.getByText('Use at least 16 characters.')).toBeVisible()
  await expect(submit).toBeDisabled()
  await password.fill('abcdefghijklmnop')
  await confirm.fill('abcdefghijklmnop')
  await expect(submit).toBeEnabled()
  try {
    await submit.click()
    const busy = page.getByRole('button', { name: 'Saving…' })
    await expect(busy).toBeDisabled()
    await expect(busy).toHaveAttribute('aria-busy', 'true')
    await expect(busy).toHaveCSS('cursor', 'wait')
    await expect(busy).toHaveCSS('pointer-events', 'auto')
  } finally {
    saving.resolve()
  }
  await expect(page).toHaveURL(destination)
  await expect(
    page.getByRole('heading', { name: 'Personal tokens', exact: true }),
  ).toBeVisible()
})

test('redirects a mounted shell when polling discovers the password gate', async ({
  page,
}) => {
  let passwordChangeRequired = false
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: { ...session, password_change_required: passwordChangeRequired },
    }),
  )
  await page.clock.install()
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: [] }),
  )
  await page.goto('/tokens')
  await expect(
    page.getByRole('heading', { name: 'Personal tokens' }),
  ).toBeVisible()

  passwordChangeRequired = true
  await page.clock.fastForward(30_001)

  await expect(page).toHaveURL('/session/password-change?redirect=%2Ftokens')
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
      ? route.fulfill({ status: 503, json: problem(503) })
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
  const visibleEnvironments = [
    { id: environmentId, name: 'Alpha', role: 'viewer' },
  ]
  await mockEnvironmentCatalog(page, visibleEnvironments)

  await page.goto(`/environments/${environmentId}`)
  await expect(
    page.getByRole('heading', {
      name: product.emptyHeading ?? 'Alpha',
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: /Environment.*Alpha/ }),
  ).toBeVisible()
  visibleEnvironments.length = 0
  await page.getByRole('button', { name: /Environment.*Alpha/ }).click()
  const menu = page.getByLabel('Environment menu', { exact: true })
  await menu.getByRole('link', { name: 'Manage environments' }).click()

  await expect(page).toHaveURL('/environments')
  await expect(menu).not.toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'No environment access' }),
  ).toBeVisible()
})

test('routes to session-ended when logout finds an expired session', async ({
  page,
}) => {
  let logoutRequests = 0
  await page.route('**/auth/logout', (route) => {
    logoutRequests += 1
    return route.fulfill({ status: 401, json: problem(401) })
  })

  await page.goto('/')
  await page.getByRole('button', { name: 'Open session menu' }).click()
  await page.getByRole('button', { name: 'Sign out' }).click()

  await expect(page).toHaveURL(/\/session\/ended\?reason=expired/)
  await expect(
    page.getByRole('heading', { name: 'Sign in again' }),
  ).toBeVisible()
  expect(logoutRequests).toBe(1)
})

test('an unmatched route offers a way back to the authenticated application', async ({
  page,
}) => {
  await page.goto('/missing-page')
  const home = page.getByRole('link', { name: `Return to ${applicationName}` })
  await expect(page).toHaveTitle(`Page not found – ${applicationName}`)
  await expect(home).toHaveAttribute('href', '/')
  await home.click()
  await expect(
    page.getByRole('button', { name: 'Open session menu' }),
  ).toBeVisible()
  await expect(page).toHaveTitle(`Overview – ${applicationName}`)
  await expect(page.locator('head title')).toHaveCount(1)
  await expect(page.getByRole('main')).toHaveCount(1)
})
