import { expectDraftRecovery } from './helpers/editor-recovery'
import { expect, test, type Page } from '@playwright/test'
import {
  environmentId,
  applicationName,
  mockApplicationReads,
  mockPopulatedOverview,
  mockEmptyDirectory,
  problem,
  session,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

test('offline verification pauses the session until reconnect', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page, true)
  let offline = false
  let failedChecks = 0
  await page.route('**/api/v1/session', (route) => {
    if (!offline) return route.fulfill({ json: session })
    failedChecks++
    return route.abort('internetdisconnected')
  })
  await page.goto('/')
  const email = page.getByText(session.email, { exact: true }).first()
  await expect(email).toBeVisible()
  offline = true
  await page.context().setOffline(true)
  await page.clock.fastForward(31_000)
  await expect.poll(() => failedChecks).toBeGreaterThan(0)
  await page.clock.fastForward(2_000)
  const verification = page.getByRole('dialog', {
    name: 'Session could not be verified',
  })
  await expect(verification).toBeVisible()
  await expect(email).toBeHidden()
  offline = false
  await page.context().setOffline(false)
  await expect(verification).toHaveCount(0)
  await expect(email).toBeVisible()
})

test('only visible interaction renews a session and a failed report triggers a passive check', async ({
  page,
}) => {
  await page.clock.install()
  let reports = 0
  let reads = 0
  let expired = false
  await mockApplicationReads(page, true)
  await page.route('**/api/v1/session', (route) => {
    reads++
    if (expired) return route.fulfill({ status: 401 })
    return route.fulfill({ json: session })
  })
  let permitted = true
  await page.route('**/api/v1/system/capabilities', (route) =>
    route.fulfill({ json: { is_system_admin: permitted } }),
  )
  await page.route('**/api/v1/session/activity', (route) => {
    reports++
    return expired ? route.fulfill({ status: 401 }) : route.fallback()
  })
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: [] }),
  )
  await page.goto('/tokens')
  await expect(
    page.getByRole('button', { name: 'Open session menu' }),
  ).toBeVisible()
  const identities = page.getByRole('link', { name: 'Identities', exact: true })
  await expect(identities).toBeVisible()
  permitted = false
  await page.evaluate(() => {
    window.dispatchEvent(new KeyboardEvent('keydown'))
    Object.defineProperty(document, 'visibilityState', {
      value: 'hidden',
      configurable: true,
    })
  })
  await page.keyboard.press('ArrowDown')
  await page.evaluate(() => {
    Reflect.deleteProperty(document, 'visibilityState')
  })
  await page.clock.fastForward(31_000)
  await expect.poll(() => reads).toBeGreaterThan(1)
  await expect(identities).toHaveCount(0)
  expect(reports).toBe(0)
  permitted = true

  await page.mouse.move(25, 30)
  await expect.poll(() => reports).toBe(1)
  await page.keyboard.press('ArrowLeft')
  await page.clock.fastForward(31_000)
  await expect.poll(() => reads).toBeGreaterThan(2)
  await expect(identities).toBeVisible()
  expect(reports).toBe(1)
  expired = true
  await page.keyboard.press('ArrowUp')
  await expect(
    page.getByRole('link', { name: 'Sign in again' }),
  ).toHaveAttribute('href', '/auth/login?return_to=%2Ftokens')
  await expect(page).toHaveURL(
    '/session/ended?reason=expired&redirect=%2Ftokens',
  )
  expect(reports).toBe(2)
})

for (const trigger of ['poll', 'browser Back'] as const) {
  test(`a failed session check on ${trigger} pauses the user profile draft`, async ({
    page,
  }) => {
    await page.clock.install()
    await mockApplicationReads(page, true)
    await mockEmptyDirectory(page)
    const mutations: { path: string; body: unknown }[] = []
    const user = {
      id: '33333333-3333-4333-8333-333333333333',
      email: 'review@example.test',
      display_name: 'Review',
      identity_provider: 'local',
      status: 'active',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }
    const other = {
      ...user,
      id: '44444444-4444-4444-8444-444444444444',
      email: 'other@example.test',
      display_name: 'Other',
    }
    await page.route('**/api/v1/users?*', (route) => {
      const search = new URL(route.request().url()).searchParams.get('search')
      const items = search === 'Other' ? [other] : [user, other]
      return route.fulfill({ json: { items, total: items.length } })
    })
    await page.route('**/api/v1/users/*', (route) => {
      const request = route.request()
      expect(request.method()).toBe('PATCH')
      const body = request.postDataJSON()
      mutations.push({ path: new URL(request.url()).pathname, body })
      return route.fulfill({ json: { ...user, ...body } })
    })
    const filtered = '/identities?q=Other'
    await page.goto(trigger === 'browser Back' ? filtered : '/identities')
    if (trigger === 'browser Back') {
      await page.getByRole('link', { name: 'Identities', exact: true }).click()
      await expect(page).toHaveURL('/identities')
    }
    const rows = page.getByRole('row', { includeHidden: true })
    const editedRow = rows.filter({ hasText: user.email })
    await editedRow.getByRole('button', { name: 'Edit', exact: true }).click()
    const { editor, save } = await expectDraftRecovery(page, trigger, {
      dialog: 'Edit user',
      field: 'Display name',
      save: 'Save changes',
      url: trigger === 'browser Back' ? filtered : '/identities',
      mutations,
    })
    if (trigger === 'browser Back') {
      await expect(page).toHaveURL(filtered)
      await expect(editedRow).toHaveCount(0)
      await expect(rows.filter({ hasText: other.email })).toHaveCount(1)
      await save.click()
      await expect(editor).toHaveCount(0)
      expect(mutations).toEqual([
        {
          path: `/api/v1/users/${user.id}`,
          body: { display_name: 'Unsaved draft' },
        },
      ])
    }
  })
}

test('passive session recovery preserves the overview without reporting activity', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page, true)
  await mockPopulatedOverview(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  let unavailable = false
  let failedReads = 0
  let recoveredReads = 0
  let activityReports = 0
  await page.route('**/api/v1/session', (route) => {
    if (unavailable) {
      failedReads++
      return route.fulfill({ status: 503, json: { title: 'Unavailable' } })
    }
    if (failedReads) recoveredReads++
    return route.fulfill({ json: session })
  })
  await page.route('**/api/v1/session/activity', (route) => {
    activityReports++
    return route.fallback()
  })
  await page.goto('/')
  await expect(
    page.getByRole('heading', { name: 'Alpha', exact: true }),
  ).toBeVisible()
  const initialReports = activityReports

  unavailable = true
  await page.clock.fastForward(31_000)
  await expect.poll(() => failedReads).toBeGreaterThan(0)
  await page.clock.fastForward(2_000)
  await expect.poll(() => failedReads).toBeGreaterThan(1)
  const verification = page.getByRole('dialog', {
    name: 'Session could not be verified',
  })
  await expect(verification).toBeVisible()
  await expect(
    page.getByRole('heading', {
      name: 'Alpha',
      exact: true,
      includeHidden: true,
    }),
  ).toHaveCount(1)
  unavailable = false
  await page.clock.fastForward(31_000)
  await expect.poll(() => recoveredReads).toBeGreaterThan(0)
  await expect(verification).toHaveCount(0)
  await expect(
    page.getByRole('heading', { name: 'Alpha', exact: true }),
  ).toBeVisible()
  expect(activityReports).toBe(initialReports)
})

async function switchAccount(page: Page) {
  const next = {
    ...session,
    user_id: crypto.randomUUID(),
    email: 'other@example.test',
    display_name: 'Other',
    csrf_token: crypto.randomUUID(),
  }
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: next }),
  )
  const reloaded = page.waitForEvent('load')
  await page.clock.fastForward(31_000)
  await reloaded
  await expect(page.getByText(next.email, { exact: true })).toBeVisible()
}

test('switching accounts clears the previous user’s personal tokens', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page, true)
  const privateToken = {
    id: '33333333-3333-4333-8333-333333333333',
    user_id: session.user_id,
    name: 'Private report',
    status: 'active',
    grants: [],
    created_at: '2026-01-01T00:00:00Z',
  }
  const visibleTokens = [privateToken]
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: visibleTokens }),
  )
  await page.goto('/tokens')
  await expect(page.getByText(privateToken.name)).toBeVisible()

  visibleTokens.length = 0
  await switchAccount(page)
  await expect(page.getByText('No personal tokens issued.')).toBeVisible()
  await expect(page.getByText(privateToken.name)).toHaveCount(0)
})

test('switching accounts clears the previous user’s environments', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page, true)
  const privateEnvironment = {
    id: '33333333-3333-4333-8333-333333333333',
    name: 'User A private environment',
  }
  const visibleEnvironments = [privateEnvironment]
  await mockEnvironmentCatalog(page, visibleEnvironments)
  await page.goto('/environments')
  await expect(
    page
      .getByRole('table', { name: 'Environments' })
      .getByText(privateEnvironment.name),
  ).toBeVisible()

  visibleEnvironments.length = 0
  await switchAccount(page)
  await expect(
    page.getByRole('heading', {
      name: 'No environments configured',
      exact: true,
    }),
  ).toBeVisible()
  await expect(page.getByText(privateEnvironment.name)).toHaveCount(0)
})

for (const reason of ['signed_out', 'logout_incomplete'] as const) {
  test(`explicit logout owns navigation when the local session ends before the ${reason} response`, async ({
    page,
  }) => {
    await page.clock.install()
    let signedOut = false
    const logoutGate = Promise.withResolvers<void>()
    await mockApplicationReads(page, true)
    await page.route('**/api/v1/session', (route) =>
      signedOut
        ? route.fulfill({ status: 401, json: problem(401) })
        : route.fulfill({ json: session }),
    )
    await page.route('**/auth/logout', async (route) => {
      signedOut = true
      await logoutGate.promise
      if (reason === 'logout_incomplete') {
        await route.fulfill({
          status: 503,
          json: { code: 'dex_revocation_failed' },
        })
      } else {
        await route.fulfill({ status: 200, body: '' })
      }
    })
    await page.route('**/api/v1/users/me/tokens', (route) =>
      route.fulfill({ json: [] }),
    )
    await page.goto('/tokens')
    await page.getByRole('button', { name: 'Open session menu' }).click()
    await page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await expect.poll(() => signedOut).toBe(true)
    await page.clock.fastForward(31_000)
    await expect(page).toHaveURL(/\/tokens$/)
    logoutGate.resolve()
    await expect(page).toHaveURL(
      new RegExp(`/session/ended\\?reason=${reason}&redirect=%2F$`),
    )
    await expect(
      page.getByRole('heading', {
        name:
          reason === 'logout_incomplete'
            ? `Signed out of ${applicationName}`
            : 'Signed out',
        exact: true,
      }),
    ).toBeVisible()
    if (reason === 'logout_incomplete') {
      await expect(page.getByRole('alert')).toHaveText(
        'Dex could not end its session.',
      )
    }
    const signIn = page.getByRole('link', { name: 'Sign in again' })
    await expect(signIn).toHaveAttribute('href', '/auth/login?return_to=%2F')
    await page.keyboard.press('Tab')
    await expect(signIn).toBeFocused()
  })
}

test('a lost administrator-dialog sign-out response gets one session check, never a repeated sign-out', async ({
  page,
}) => {
  await mockApplicationReads(page, true)
  let attempts = 0
  let checks = 0
  await page.route('**/api/v1/session', (route) => {
    if (!attempts) return route.fulfill({ json: session })
    checks++
    return route.fulfill({ status: 401, json: problem(401) })
  })
  await page.route('**/api/v1/system/capabilities', (route) =>
    route.fulfill({ status: 503, json: problem(503) }),
  )
  await page.route('**/auth/logout', (route) => {
    attempts++
    return route.abort('failed')
  })
  await page.goto('/identities')
  const dialog = page.getByRole('dialog', {
    name: 'Administrator access could not be verified',
  })
  await dialog.getByRole('button', { name: 'Sign out' }).click()
  await expect(
    page.getByRole('heading', { name: 'Sign-out unconfirmed' }),
  ).toBeVisible()
  expect(attempts).toBe(1)
  expect(checks).toBe(1)
})

test('terminal auth destinations do not become a sign-in return loop', async ({
  page,
}) => {
  await page.goto(
    '/session/ended?reason=expired&redirect=%2Fsession%2Fended%3Freason%3Dsigned_out',
  )
  await expect(
    page.getByRole('link', { name: 'Sign in again' }),
  ).toHaveAttribute('href', '/auth/login?return_to=%2F')
})

for (const path of ['/tokens', '/session/password-change'] as const) {
  test(`can sign out during a verification outage from ${path}`, async ({
    page,
  }) => {
    await page.clock.install()
    await mockApplicationReads(page, true)
    await page.route('**/api/v1/users/me/tokens', (route) =>
      route.fulfill({ json: [] }),
    )
    let unavailable = false
    let failedChecks = 0
    await page.route('**/api/v1/session', (route) => {
      if (!unavailable) {
        return route.fulfill({
          json: {
            ...session,
            password_change_required: path === '/session/password-change',
          },
        })
      }
      failedChecks++
      return route.fulfill({ status: 503, json: problem(503) })
    })
    const logoutGate = Promise.withResolvers<void>()
    let attempts = 0
    await page.route('**/auth/logout', async (route) => {
      attempts++
      await logoutGate.promise
      if (path === '/session/password-change' && attempts === 1) {
        unavailable = false
        return route.abort('failed')
      }
      await route.fulfill({
        status: 503,
        json: { code: 'dex_revocation_failed' },
      })
    })

    await page.goto(path)
    await expect(
      page.getByRole('heading', {
        name: path === '/tokens' ? 'Personal tokens' : 'Set a new password',
        exact: true,
      }),
    ).toBeVisible()
    unavailable = true
    await page.clock.fastForward(31_000)
    await expect.poll(() => failedChecks).toBeGreaterThan(0)
    await page.clock.fastForward(2_000)

    const verification = page.getByRole('dialog', {
      name: 'Session could not be verified',
    })
    await verification.getByRole('button', { name: 'Sign out' }).click()
    await expect(
      verification.getByRole('button', { name: 'Signing out…' }),
    ).toBeDisabled()
    await expect(
      verification.getByRole('button', { name: 'Retry session check' }),
    ).toBeDisabled()
    logoutGate.resolve()
    if (path === '/session/password-change') {
      await expect(
        page.getByLabel('New password', { exact: true }),
      ).toBeVisible()
      await expect(page.getByRole('alert')).toContainText(
        'Sign out could not be completed',
      )
      expect(attempts).toBe(1)
      await page.getByRole('button', { name: 'Try signing out again' }).click()
    }
    await expect(
      page.getByRole('heading', { name: `Signed out of ${applicationName}` }),
    ).toBeVisible()
    await expect(page.getByText('Dex could not end its session.')).toBeVisible()
  })
}
