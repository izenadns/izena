import { randomUUID } from 'node:crypto'
import { expect, test, type Page } from '@playwright/test'
import { mockApplicationReads, session } from './helpers/application'

async function mockTokenScopeNames(
  page: Page,
  scope: 'environment' | 'server' | 'zone',
  distinctZones = false,
) {
  await mockApplicationReads(page)
  const environmentId = randomUUID(),
    serverId = randomUUID()
  const zoneId = 'opaque-zone-id'
  const names = {
    environment: 'Production',
    server: 'Primary DNS',
    zone: 'review.example.',
  }
  const tokens = Array.from({ length: 13 }, (_, index) => ({
    id: randomUUID(),
    user_id: session.user_id,
    name: `credential-${index + 1}`,
    created_at: '2026-01-01T00:00:00Z',
    status: 'active',
    disabled_at: null,
    grants: [
      {
        environment_id: environmentId,
        server_id: scope === 'environment' ? undefined : serverId,
        zone_id:
          scope === 'zone'
            ? distinctZones
              ? `${zoneId}-${index + 1}`
              : zoneId
            : undefined,
        role: 'viewer',
      },
    ],
  }))
  const state = {
    waiting: false,
    tokenReads: 0,
    unavailable: false,
    zoneReads: [] as string[],
  }
  const { promise: gate, resolve: release } = Promise.withResolvers<void>()
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname
    if (path === '/api/v1/users/me/tokens') {
      state.tokenReads++
      return route.fulfill({ json: tokens })
    }
    const zonePath = `/api/v1/environments/${environmentId}/servers/${serverId}/zones/`
    const zoneTarget =
      path.startsWith(zonePath) && path.endsWith('/metadata')
        ? decodeURIComponent(path.slice(zonePath.length, -'/metadata'.length))
        : undefined
    const dimension =
      path === '/api/v1/environments'
        ? 'environment'
        : path === `/api/v1/environments/${environmentId}/servers/${serverId}`
          ? 'server'
          : zoneTarget
            ? 'zone'
            : undefined
    if (!dimension) return route.fallback()
    if (zoneTarget) state.zoneReads.push(zoneTarget)
    if (dimension === scope) {
      state.waiting = true
      await gate
    }
    if (state.unavailable && dimension !== 'environment')
      return route.fulfill({
        status: 404,
        json: {
          status: 404,
          title: 'Not found',
          detail: 'Resource unavailable',
          errors: [],
        },
      })
    if (dimension === 'environment')
      return route.fulfill({
        json: {
          items: [
            { id: environmentId, name: names.environment, role: 'viewer' },
          ],
          total: 1,
          limit: 100,
          offset: 0,
        },
      })
    if (dimension === 'server')
      return route.fulfill({
        json: {
          id: serverId,
          environment_id: environmentId,
          name: names.server,
          role: 'viewer',
          provider: 'fixture-dns',
          provider_name: 'Fixture DNS',
          settings: {
            base_url: 'https://dns.example.test',
            server_id: 'localhost',
          },
          credential_configured: true,
          configured_fields: ['base_url', 'server_id', 'api_key'],
          last_test_status: 'passed',
        },
      })
    return route.fulfill({
      json: {
        id: zoneTarget,
        name: names.zone,
        kind: 'native',
        role: 'viewer',
        rrsets: [],
        dnssec: false,
      },
    })
  })
  return { state, release, tokens, name: names[scope] }
}

for (const scope of ['environment', 'server', 'zone'] as const) {
  test(`personal-token search preserves page two while ${scope} names load`, async ({
    page,
  }) => {
    await page.clock.install()
    const fixture = await mockTokenScopeNames(page, scope)
    await page.goto(
      `/tokens?q=${encodeURIComponent(fixture.name)}&page=2&pageSize=10`,
    )
    try {
      await expect
        .poll(() => fixture.state.waiting && fixture.state.tokenReads > 0)
        .toBe(true)
      await page.clock.runFor(1_000)
      await expect
        .poll(() => new URL(page.url()).searchParams.get('page'))
        .toBe('2')
      await expect(
        page.getByRole('status').filter({ hasText: 'Loading tokens…' }),
      ).toBeVisible()
      await expect(
        page.getByText('No tokens match the current filters.', { exact: true }),
      ).not.toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Previous', exact: true }),
      ).toBeDisabled()
    } finally {
      fixture.release()
    }
    await expect(
      page.getByText('Showing 11–13 of 13', { exact: true }),
    ).toBeVisible()
    await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
    await expect(
      page.getByText('credential-1', { exact: true }),
    ).not.toBeVisible()
    await expect
      .poll(() => new URL(page.url()).searchParams.get('page'))
      .toBe('2')
    await expect(
      page.getByRole('searchbox', { name: 'Search tokens', exact: true }),
    ).toHaveValue(fixture.name)
  })
}

test('unfiltered personal tokens do not wait for permission names', async ({
  page,
}) => {
  const fixture = await mockTokenScopeNames(page, 'zone')
  await page.goto('/tokens?page=2&pageSize=10')
  try {
    await expect.poll(() => fixture.state.waiting).toBe(true)
    await expect(
      page.getByText('Showing 11–13 of 13', { exact: true }),
    ).toBeVisible()
    await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Previous', exact: true }),
    ).toBeEnabled()
    await expect
      .poll(() => new URL(page.url()).searchParams.get('page'))
      .toBe('2')
  } finally {
    fixture.release()
  }
})

test('reads zone metadata for only the visible unfiltered token page', async ({
  page,
}) => {
  const fixture = await mockTokenScopeNames(page, 'zone', true)
  await page.goto('/tokens?page=2&pageSize=10')
  try {
    await expect(
      page.getByText('Showing 11–13 of 13', { exact: true }),
    ).toBeVisible()
    await expect
      .poll(() => fixture.state.zoneReads.toSorted())
      .toEqual(['opaque-zone-id-11', 'opaque-zone-id-12', 'opaque-zone-id-13'])
  } finally {
    fixture.release()
  }
})

test('personal-token search settles unavailable names and missing environments', async ({
  page,
}) => {
  const fixture = await mockTokenScopeNames(page, 'zone')
  fixture.state.unavailable = true
  const lostEnvironment = randomUUID()
  for (const token of fixture.tokens)
    token.grants.push({ ...token.grants[0]!, environment_id: lostEnvironment })
  await page.goto('/tokens?q=Unavailable&page=2&pageSize=10')
  try {
    await expect.poll(() => fixture.state.waiting).toBe(true)
  } finally {
    fixture.release()
  }
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  const row = page.getByRole('row').filter({ hasText: 'credential-11' })
  await expect(row).toContainText('Unavailable server')
  await expect(row).toContainText('Unavailable zone')
  await expect(row).toContainText(
    `Unavailable environment · ${lostEnvironment}`,
  )
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')
})

test('personal-token search corrects an out-of-range page after names resolve', async ({
  page,
}) => {
  await page.clock.install()
  const fixture = await mockTokenScopeNames(page, 'server')
  await page.goto(
    `/tokens?q=${encodeURIComponent(fixture.name)}&page=3&pageSize=10`,
  )
  try {
    await expect
      .poll(() => fixture.state.waiting && fixture.state.tokenReads > 0)
      .toBe(true)
    await page.clock.runFor(1_000)
    await expect
      .poll(() => new URL(page.url()).searchParams.get('page'))
      .toBe('3')
  } finally {
    fixture.release()
  }
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')
})

test('browser Back restores personal-token search and pagination together', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page)
  const tokens = Array.from({ length: 13 }, (_, index) => ({
    id: randomUUID(),
    user_id: session.user_id,
    name: 'credential-' + (index + 1),
    created_at: '2026-01-01T00:00:00Z',
    status: 'disabled',
    grants: [],
  }))
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: tokens }),
  )
  const url = '/tokens?q=Disabled&page=2&pageSize=10'
  await page.goto(url)
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await page
    .getByRole('button', { name: 'Open session menu', exact: true })
    .click()
  await page
    .getByRole('button', { name: 'Personal tokens', exact: true })
    .click()
  const search = page.getByRole('searchbox', {
    name: 'Search tokens',
    exact: true,
  })
  await expect(search).toHaveValue('')
  await search.focus()
  await page.keyboard.type('credential-1')
  await expect
    .poll(() => new URL(page.url()).searchParams.get('q'))
    .toBe('credential-1')
  await page.clock.runFor(500)
  await expect(
    page.getByText('Showing 1–5 of 5', { exact: true }),
  ).toBeVisible()
  await page.goBack()
  await page.clock.runFor(1_000)
  await expect(search).toHaveValue('Disabled')
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')
})

for (const kind of ['empty', 'inherited'] as const) {
  test(`personal-token search does not wait for names for ${kind} tokens`, async ({
    page,
  }) => {
    const fixture = await mockTokenScopeNames(page, 'environment')
    if (kind === 'empty') fixture.tokens.length = 0
    else for (const token of fixture.tokens) token.grants.length = 0
    await page.goto('/tokens?q=credential&page=2&pageSize=10')
    try {
      await expect.poll(() => fixture.state.waiting).toBe(true)
      if (kind === 'empty') {
        await expect(
          page.getByText('No personal tokens issued.', { exact: true }),
        ).toBeVisible()
        await expect
          .poll(() => new URL(page.url()).searchParams.has('page'))
          .toBe(false)
      } else {
        await expect(
          page.getByText('Showing 11–13 of 13', { exact: true }),
        ).toBeVisible()
        await expect(
          page.getByText('credential-11', { exact: true }),
        ).toBeVisible()
        await expect
          .poll(() => new URL(page.url()).searchParams.get('page'))
          .toBe('2')
      }
    } finally {
      fixture.release()
    }
  })
}

test('a token request failure remains recoverable while permission names load', async ({
  page,
}) => {
  const fixture = await mockTokenScopeNames(page, 'environment')
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({
      status: 503,
      json: {
        status: 503,
        title: 'Unavailable',
        detail: 'Token service unavailable',
        errors: [],
      },
    }),
  )
  await page.goto('/tokens?q=Production&page=2&pageSize=10')
  try {
    await expect.poll(() => fixture.state.waiting).toBe(true)
    await expect(
      page.getByText('Tokens could not be loaded.', { exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Refresh tokens', exact: true }),
    ).toBeEnabled()
  } finally {
    fixture.release()
  }
})

test('token search matches status and corrects an out-of-range page', async ({
  page,
}) => {
  await mockApplicationReads(page)
  const tokens = Array.from({ length: 12 }, (_, index) => ({
    id: randomUUID(),
    user_id: session.user_id,
    name: 'Report ' + (index + 1),
    created_at: '2026-01-01T00:00:00Z',
    status: index === 0 ? 'provisioning' : 'disabled',
    grants: [],
  }))
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: tokens }),
  )
  await page.goto('/tokens?q=Disabled&page=3&pageSize=10')
  await expect(
    page.getByText('Showing 11–11 of 11', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Report 12', { exact: true })).toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')

  await page.goto('/tokens?q=Disabled&state=provisioning')
  await expect(
    page.getByText('No tokens match the current filters.'),
  ).toBeVisible()

  await page.goto('/tokens?q=1+provisioning')
  await expect(
    page.getByText('No tokens match the current filters.'),
  ).toBeVisible()

  await page.goto('/tokens?q=provisioning')
  await expect(page.getByText('Report 1', { exact: true })).toBeVisible()

  await page.goto('/tokens?q=Pending+setup')
  await expect(page.getByText('Report 1', { exact: true })).toBeVisible()
  await page.reload()
  const search = page.getByRole('searchbox', { name: 'Search tokens' })
  await expect(search).toHaveValue('Pending setup')
  await expect(
    page.getByText('Showing 1–1 of 1', { exact: true }),
  ).toBeVisible()
})
