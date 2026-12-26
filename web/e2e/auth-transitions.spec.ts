import { zoneCapabilities } from './helpers/dns-capabilities'
import { expect, test } from '@playwright/test'
import {
  environmentId,
  mockApplicationReads,
  mockSystemCapabilities,
  problem,
  session,
} from './helpers/application'
import { directoryPage, zoneDirectory, mockDNSReads } from './helpers/dns'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

for (const { workflow, failure } of [
  { workflow: 'server connection', failure: 'HTTP error' },
  { workflow: 'user profile', failure: 'HTTP error' },
  { workflow: 'user profile', failure: 'invalid response body' },
] as const) {
  test(`a session ${failure} pauses the ${workflow} draft until retry succeeds`, async ({
    page,
  }) => {
    await page.clock.install()
    await mockApplicationReads(page, true)
    await mockDNSReads(page)
    await mockEnvironmentCatalog(page, [
      { id: environmentId, name: 'Alpha', role: 'owner' },
    ])
    let sessionStatus = 200
    let failedChecks = 0
    let mutations = 0
    await page.route('**/api/v1/session', (route) => {
      if (sessionStatus !== 200) {
        failedChecks++
        if (sessionStatus === 503 && failure === 'invalid response body')
          return route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: '{"user_id":',
          })
        return route.fulfill({
          status: sessionStatus,
          json: problem(sessionStatus),
        })
      }
      return route.fulfill({ json: session })
    })
    const user = {
      id: '33333333-3333-4333-8333-333333333333',
      email: 'review@example.test',
      display_name: 'Review',
      identity_provider: 'local',
      status: 'active',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }
    await page.route('**/api/v1/users?*', (route) =>
      route.fulfill({ json: { items: [user], total: 1 } }),
    )
    await page.route('**/api/v1/system/administrators', (route) =>
      route.fulfill({ json: [] }),
    )
    await page.route(
      workflow === 'server connection'
        ? `**/api/v1/environments/${environmentId}/servers/77777777-7777-4777-8777-777777777777`
        : `**/api/v1/users/${user.id}`,
      (route) => {
        mutations++
        return route.fulfill({ json: user })
      },
    )
    await page.goto(
      workflow === 'server connection'
        ? `/environments/${environmentId}/servers`
        : '/identities',
    )
    await page
      .getByRole('button', {
        name: workflow === 'server connection' ? 'Configure' : 'Edit',
        exact: true,
      })
      .click()
    const editor = page.getByRole('dialog', {
      name:
        workflow === 'server connection' ? 'Configure connection' : 'Edit user',
      includeHidden: true,
    })
    const field = editor.getByRole('textbox', {
      name: workflow === 'server connection' ? 'Friendly name' : 'Display name',
      includeHidden: true,
    })
    await field.fill('Unsaved draft')

    sessionStatus = 503
    await page.clock.fastForward(31_000)
    await expect.poll(() => failedChecks).toBeGreaterThan(0)
    await page.clock.fastForward(2_000)
    await expect.poll(() => failedChecks).toBeGreaterThan(1)
    const verification = page.getByRole('dialog', {
      name: 'Session could not be verified',
    })
    await expect(verification).toBeVisible()
    await expect(field).toHaveValue('Unsaved draft')
    await page.keyboard.press('Escape')
    await expect(verification).toBeVisible()
    const retry = verification.getByRole('button', {
      name: 'Retry session check',
    })
    await expect(retry).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(
      verification.getByRole('button', { name: 'Sign out' }),
    ).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(retry).toBeFocused()
    await expect(
      editor
        .getByRole('button', {
          name:
            workflow === 'server connection'
              ? 'Save connection'
              : 'Save changes',
          exact: true,
          includeHidden: true,
        })
        .click({ timeout: 300 }),
    ).rejects.toThrow(/Timeout/)
    expect(mutations).toBe(0)

    sessionStatus = 200
    await verification
      .getByRole('button', { name: 'Retry session check' })
      .click()
    await expect(verification).toHaveCount(0)
    await expect(editor).toBeVisible()
    await expect(field).toHaveValue('Unsaved draft')
    expect(mutations).toBe(0)
    expect(new URL(page.url()).pathname).toBe(
      workflow === 'server connection'
        ? `/environments/${environmentId}/servers`
        : '/identities',
    )

    sessionStatus = 401
    await page.clock.fastForward(31_000)
    await expect(page).toHaveURL(/\/session\/ended\?reason=expired&redirect=/)
    await expect(editor).toHaveCount(0)
  })
}

test('browser Back pauses an RRset draft when session revalidation fails and preserves it through recovery', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page)
  await mockDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route(
    (url) => url.pathname.startsWith('/auth/'),
    (route) => route.abort('blockedbyclient'),
  )
  let sessionStatus = 200
  let failedChecks = 0
  await page.route('**/api/v1/session', (route) => {
    if (sessionStatus !== 200) {
      failedChecks++
      return route.fulfill({
        status: sessionStatus,
        json: problem(sessionStatus),
      })
    }
    return route.fulfill({ json: session })
  })
  const serverId = '77777777-7777-4777-8777-777777777777'
  const zonePath = `/api/v1/environments/${environmentId}/servers/${serverId}/zones`
  const zones = ['first.test.', 'second.test.'].map((name) => ({
    zone_context: (name === 'first.test.' ? 'A' : 'B').repeat(43),
    id: name,
    name,
    role: 'owner',
    kind: 'native',
    capabilities: zoneCapabilities('native'),
    dnssec: false,
    rrsets: [],
  }))
  await page.route(zoneDirectory, (route) =>
    route.fulfill({ json: directoryPage(serverId, zones) }),
  )
  for (const zone of zones)
    await page.route(`**${zonePath}/${zone.id}`, (route) =>
      route.fulfill({ json: zone }),
    )
  let savedPath: string | undefined
  let savedBody: unknown
  await page.route(`**${zonePath}/*/rrsets`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      'create.' + 'B'.repeat(43),
    )
    savedPath = new URL(route.request().url()).pathname
    savedBody = route.request().postDataJSON()
    return route.fulfill({ json: savedBody })
  })
  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=first.test.`,
  )
  await page.getByRole('button', { name: /second.test.*Primary DNS/ }).click()
  await expect(
    page.getByRole('heading', { name: 'second.test.', exact: true }),
  ).toBeVisible()
  await page.getByRole('button', { name: '+ RRset', exact: true }).click()
  const editor = page.getByRole('dialog', {
    name: 'New RRset — second.test. (Primary DNS)',
    includeHidden: true,
  })
  const owner = editor.getByRole('textbox', {
    name: 'Owner name',
    exact: true,
    includeHidden: true,
  })
  await owner.fill('www')
  await editor.getByRole('textbox', { name: 'IPv4 address' }).fill('192.0.2.52')

  sessionStatus = 503
  await page.goBack()
  await expect.poll(() => failedChecks).toBeGreaterThan(0)
  await page.clock.fastForward(2_000)
  await expect.poll(() => failedChecks).toBeGreaterThan(1)
  await expect(page).toHaveURL(/zone=first.test\./)
  const verification = page.getByRole('dialog', {
    name: 'Session could not be verified',
  })
  await expect(verification).toBeVisible()
  await expect(owner).toHaveValue('www')
  await expect(
    editor
      .getByRole('button', {
        name: 'Create RRset',
        exact: true,
        includeHidden: true,
      })
      .click({ timeout: 300 }),
  ).rejects.toThrow(/Timeout/)
  expect(savedPath).toBeUndefined()

  sessionStatus = 200
  await verification
    .getByRole('button', { name: 'Retry session check' })
    .click()
  await expect(verification).toHaveCount(0)
  await expect(editor).toBeVisible()
  await expect(owner).toHaveValue('www')
  await editor
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await expect(editor).toHaveCount(0)
  expect(savedPath).toBe(`${zonePath}/second.test./rrsets`)
  expect(savedBody).toMatchObject({
    name: 'www.second.test.',
    type: 'A',
    records: [{ content: '192.0.2.52' }],
  })
})

test('passive session recovery preserves the overview without reporting activity', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page, true)
  await mockDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  let unavailable = false
  let failedReads = 0
  let recoveredReads = 0
  let activityReports = 0
  const deadline = '2099-01-01T00:00:00Z'
  await page.route('**/api/v1/session', (route) => {
    if (unavailable) {
      failedReads++
      return route.fulfill({ status: 503, json: { title: 'Unavailable' } })
    }
    if (failedReads) recoveredReads++
    return route.fulfill({
      json: {
        user_id: '11111111-1111-4111-8111-111111111111',
        email: 'review@example.test',
        display_name: 'Review',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
        idle_expires_at: deadline,
        absolute_expires_at: deadline,
      },
    })
  })
  await page.route('**/api/v1/session/activity', (route) => {
    activityReports++
    return route.fulfill({
      json: { idle_expires_at: deadline, absolute_expires_at: deadline },
    })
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

test('a different signed-in user cannot inherit the previous user’s page data', async ({
  page,
}) => {
  await page.clock.install()
  let currentUser = 'A'
  let sessionBReads = 0
  const deadline = '2099-01-01T00:00:00Z'
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page, true)
  await page.route('**/api/v1/session', (route) => {
    if (currentUser === 'B') sessionBReads++
    return route.fulfill({
      json: {
        user_id:
          currentUser === 'A'
            ? '11111111-1111-4111-8111-111111111111'
            : '22222222-2222-4222-8222-222222222222',
        email: `${currentUser.toLowerCase()}@example.test`,
        display_name: `User ${currentUser}`,
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: `csrf-${currentUser}`,
        idle_expires_at: deadline,
        absolute_expires_at: deadline,
      },
    })
  })
  await page.route('**/api/v1/session/activity', (route) =>
    route.fulfill({
      json: { idle_expires_at: deadline, absolute_expires_at: deadline },
    }),
  )
  await page.route('**/api/v1/environments?*', (route) =>
    route.fulfill({
      json: {
        items:
          currentUser === 'A'
            ? [
                {
                  id: '33333333-3333-4333-8333-333333333333',
                  name: 'User A private environment',
                  created_at: '2026-01-01T00:00:00Z',
                  updated_at: '2026-01-01T00:00:00Z',
                },
              ]
            : [],
        total: currentUser === 'A' ? 1 : 0,
        limit: 50,
        offset: 0,
      },
    }),
  )
  await page.goto('/environments')
  await expect(
    page
      .getByRole('table', { name: 'Environments' })
      .getByText('User A private environment'),
  ).toBeVisible()

  // Another tab signs A out and B in before this tab's next session poll.
  currentUser = 'B'
  const reloaded = page.waitForEvent('load')
  await page.clock.fastForward(31_000)
  await expect.poll(() => sessionBReads).toBeGreaterThan(0)
  await reloaded
  await expect(
    page.getByRole('heading', { name: 'Environments' }),
  ).toBeVisible()
  await expect(page.getByText('User A private environment')).toHaveCount(0)
})

for (const reason of ['signed_out', 'logout_incomplete'] as const) {
  test(`explicit logout owns navigation when the local session ends before the ${reason} response`, async ({
    page,
  }) => {
    await page.clock.install()
    let signedOut = false
    let releaseLogout = () => {}
    const logoutGate = new Promise<void>((resolve) => {
      releaseLogout = resolve
    })
    await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
    await mockSystemCapabilities(page, true)
    await page.route('**/api/v1/session', (route) =>
      signedOut
        ? route.fulfill({
            status: 401,
            json: { status: 401, title: 'Unauthorized' },
          })
        : route.fulfill({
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
      route.fulfill({ json: { items: [], total: 0, limit: 100, offset: 0 } }),
    )
    await page.route('**/auth/logout', async (route) => {
      signedOut = true
      await logoutGate
      if (reason === 'logout_incomplete') {
        await route.fulfill({
          status: 503,
          json: { code: 'dex_revocation_failed' },
        })
      } else {
        await route.fulfill({ status: 200, body: '' })
      }
    })
    await page.goto('/environments')
    await page.getByRole('button', { name: 'Open session menu' }).click()
    await page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await expect.poll(() => signedOut).toBe(true)
    await page.clock.fastForward(31_000)
    await expect(page).toHaveURL(/\/environments$/)
    releaseLogout()
    await expect(page).toHaveURL(
      new RegExp(`/session/ended\\?reason=${reason}&redirect=%2F$`),
    )
    await expect(
      page.getByRole('heading', {
        name:
          reason === 'logout_incomplete' ? 'Signed out of Izena' : 'Signed out',
        exact: true,
      }),
    ).toBeVisible()
    if (reason === 'logout_incomplete') {
      await expect(
        page.getByText('Dex could not end its session.'),
      ).toBeVisible()
    }
    await expect(
      page.getByRole('link', { name: 'Sign in again' }),
    ).toHaveAttribute('href', '/auth/login?return_to=%2F')
  })
}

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

for (const path of ['/environments', '/session/password-change'] as const) {
  test(`can sign out during a verification outage from ${path}`, async ({
    page,
  }) => {
    await page.clock.install()
    await mockApplicationReads(page, true)
    await mockEnvironmentCatalog(page, [])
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
    let releaseLogout = () => {}
    const logoutGate = new Promise<void>((resolve) => {
      releaseLogout = resolve
    })
    await page.route('**/auth/logout', async (route) => {
      await logoutGate
      await route.fulfill({
        status: 503,
        json: { code: 'dex_revocation_failed' },
      })
    })

    await page.goto(path)
    await expect(
      page.getByRole('heading', {
        name:
          path === '/environments'
            ? 'No environments configured'
            : 'Set a new password',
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
    releaseLogout()
    await expect(
      page.getByRole('heading', { name: 'Signed out of Izena' }),
    ).toBeVisible()
    await expect(page.getByText('Dex could not end its session.')).toBeVisible()
  })
}
