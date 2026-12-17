import { zoneCapabilities } from './helpers/dns-capabilities'
import { expect, test, type Page } from '@playwright/test'

const environmentId = '11111111-1111-4111-8111-111111111111'
const serverId = '22222222-2222-4222-8222-222222222222'
const zoneId = 'example.test.'
const prefix = `/api/v1/environments/${environmentId}`

async function layoutFixture(
  page: Page,
  environmentCount = 1,
  isSystemAdmin = true,
) {
  const environments = Array.from({ length: environmentCount }, (_, index) => ({
    id:
      index === 0
        ? environmentId
        : `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
    name: `Environment ${index + 1}`,
    role: 'owner',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }))
  const server = {
    role: 'owner',
    id: serverId,
    environment_id: environmentId,
    name: 'Primary',
    provider: 'powerdns-authoritative',
    provider_name: 'PowerDNS Authoritative',
    settings: { base_url: 'https://dns.example.test', server_id: 'localhost' },
    credential_configured: true,
    configured_fields: ['base_url', 'server_id', 'api_key'],
    last_test_status: 'passed',
    last_tested_at: '2026-01-01T00:00:00Z',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  const rrsets = Array.from({ length: 40 }, (_, index) => ({
    name: `host-${String(index).padStart(2, '0')}.${zoneId}`,
    type: 'A',
    ttl: 300,
    records: [{ content: `192.0.2.${index + 1}`, disabled: false }],
    comments: [],
  }))
  const zones = Array.from({ length: 40 }, (_, index) => ({
    role: 'owner',
    id: index ? `zone-${String(index).padStart(2, '0')}.test.` : zoneId,
    name: index ? `zone-${String(index).padStart(2, '0')}.test.` : zoneId,
    kind: 'native',
    capabilities: zoneCapabilities('native'),
    dnssec: false,
    serial: 1,
    rrsets: [],
  }))
  await page.route('**/api/v1/**', (route) => {
    if (
      new URL(route.request().url()).pathname.endsWith('/audit-filter-choices')
    )
      return route.fulfill({ json: { items: [], next_cursor: null } })
    const url = new URL(route.request().url()),
      path = decodeURIComponent(url.pathname)
    if (url.pathname === '/api/v1/system/capabilities')
      return route.fulfill({ json: { is_system_admin: isSystemAdmin } })
    if (path === '/api/v1/session')
      return route.fulfill({
        json: {
          user_id: environmentId,
          email: 'review@example.test',
          display_name: 'Review',
          identity_provider: 'local',
          password_change_required: false,
          csrf_token: 'csrf',
        },
      })
    if (path === '/api/v1/environments') {
      const limit = Number(url.searchParams.get('limit') ?? 100),
        offset = Number(url.searchParams.get('offset') ?? 0)
      return route.fulfill({
        json: {
          items: environments.slice(offset, offset + limit),
          total: environments.length,
          limit,
          offset,
        },
      })
    }
    if (
      ['/api/v1/users', '/api/v1/groups', '/api/v1/service-accounts'].includes(
        path,
      )
    )
      return route.fulfill({
        json: { items: [], total: 0, limit: 20, offset: 0 },
      })
    if (/^\/api\/v1\/environments\/[^/]+\/census$/.test(path))
      return route.fulfill({
        json:
          path === `${prefix}/census`
            ? {
                refresh_pending: false,
                collected_at: '2026-01-01T00:00:00Z',
                servers: [
                  {
                    id: serverId,
                    name: 'Primary',
                    provider: 'powerdns-authoritative',
                    test_status: 'passed',
                    test_code: 'ok',
                    zones_read: true,
                    incomplete: false,
                    zone_count: zones.length,
                    record_count: zones.length * rrsets.length,
                    record_model: 'rrsets',
                  },
                ],
                zones: {
                  complete: true,
                  dnssec: { signed: 0, unsigned: zones.length, unknown: 0 },
                  by_provider: zones.length
                    ? [{ key: 'powerdns-authoritative', count: zones.length }]
                    : [],
                  by_kind: [{ key: 'native', count: zones.length }],
                },
                records: {
                  complete: true,
                  models: ['rrsets'],
                  by_type: [
                    { type: 'A', count: zones.length * rrsets.length - 41 },
                    { type: 'TXT', count: 35 },
                    { type: 'CAA', count: 5 },
                    { type: 'PTR', count: 1 },
                  ],
                },
                audit_activity: Array.from({ length: 20 }, (_, index) => ({
                  day: `2025-12-${String(index + 12).padStart(2, '0')}`,
                  succeeded: index === 18 ? 16 : index === 19 ? 3 : 0,
                  failed: index === 19 ? 1 : 0,
                  started: 0,
                  total: index === 18 ? 16 : index === 19 ? 4 : 0,
                })),
                audit_by_resource: [
                  { key: 'zones', count: 16 },
                  { key: 'records', count: 4 },
                ],
              }
            : {
                refresh_pending: false,
                collected_at: '2026-01-01T00:00:00Z',
                servers: [],
                zones: {
                  complete: true,
                  dnssec: { signed: 0, unsigned: 0, unknown: 0 },
                  by_provider: [],
                  by_kind: [],
                },
                records: {
                  complete: true,
                  models: [],
                  by_type: [],
                },
                audit_activity: [],
                audit_by_resource: [],
              },
      })
    if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
      return route.fulfill({
        json: {
          items: path === `${prefix}/servers` ? [server] : [],
          total: path === `${prefix}/servers` ? 1 : 0,
          limit: 100,
          offset: 0,
        },
      })
    if (path === `${prefix}/servers/${serverId}`)
      return route.fulfill({ json: server })
    if (path === `${prefix}/servers/${serverId}/zones`)
      return route.fulfill({ json: { items: zones } })
    if (path.endsWith('/dnssec'))
      return route.fulfill({ json: { enabled: false, keys: [] } })
    if (path.includes('/audit-events'))
      return route.fulfill({
        json: {
          items: Array.from({ length: 20 }, (_, index) => ({
            id: `event-${index}`,
            environment_id: environmentId,
            actor_kind: 'user',
            actor_id: environmentId,
            actor_name: 'Reviewer',
            action: 'zone.update',
            resource_type: 'zone',
            resource_id: `audit-zone-${index}.test.`,
            status: 'succeeded',
            created_at: '2026-01-01T00:00:00Z',
            details: {},
            server_id: serverId,
          })).slice(0, Number(url.searchParams.get('limit') ?? 20)),
          next_cursor: null,
        },
      })
    const zone = zones.find(
      (item) => path === `${prefix}/servers/${serverId}/zones/${item.id}`,
    )
    if (zone) return route.fulfill({ json: { ...zone, rrsets } })
    return route.fulfill({ json: [] })
  })
}

for (const width of [320, 375, 768, 1024, 1440]) {
  test(`Identities is global navigation outside the environment menu at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 })
    await layoutFixture(page)
    await page.goto('/')
    const header = page.getByRole('banner')
    const environment = header.getByRole('button', {
      name: 'Environment Environment 1',
      exact: true,
    })
    const profile = header.getByRole('button', { name: 'Open session menu' })
    expect((await header.boundingBox())!.height).toBe(44)
    if (width >= 1024) {
      await expect(environment).toBeVisible()
      const primary = header.getByRole('navigation', {
        name: 'Primary navigation',
        exact: true,
      })
      await expect(
        primary.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
      const identities = header
        .getByRole('navigation', { name: 'Global navigation' })
        .getByRole('link', { name: 'Identities', exact: true })
      await expect(identities).toBeVisible()
      const envBox = (await environment.boundingBox())!,
        globalBox = (await identities.boundingBox())!,
        profileBox = (await profile.boundingBox())!
      expect(globalBox.x + globalBox.width).toBeLessThanOrEqual(envBox.x)
      expect(envBox.x + envBox.width).toBeLessThanOrEqual(profileBox.x)
      await identities.click()
      await expect(identities).toHaveAttribute('aria-current', 'page')
    } else {
      await expect(environment).toHaveCount(0)
      await expect(
        header.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
      await header
        .getByRole('button', { name: 'Open primary navigation' })
        .click()
      const sheet = page.getByRole('dialog')
      await expect(sheet).toHaveAccessibleName('Navigation')
      await expect(sheet).not.toHaveAttribute('aria-describedby')
      await expect(sheet.locator('p')).toHaveCount(0)
      const primary = sheet.getByRole('navigation', {
        name: 'Primary navigation',
        exact: true,
      })
      await expect(
        primary.getByRole('link', { name: 'DNS', exact: true }),
      ).toBeVisible()
      await expect(
        primary.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
      const global = sheet.getByRole('navigation', {
        name: 'Global navigation',
        exact: true,
      })
      await expect(
        global.getByRole('heading', { name: 'Global', exact: true }),
      ).toBeVisible()
      await expect(
        global.getByRole('heading', { name: 'Global', exact: true }),
      ).toHaveCSS('border-bottom-width', '1px')
      await expect(
        global.getByRole('button', {
          name: 'Environment Environment 1',
          exact: true,
        }),
      ).toBeVisible()
      const identities = global.getByRole('link', {
        name: 'Identities',
        exact: true,
      })
      const disclosure = global.getByRole('button', {
        name: 'Environment Environment 1',
        exact: true,
      })
      const manage = global.getByRole('link', {
        name: 'Manage environments',
        exact: true,
      })
      expect((await identities.boundingBox())!.y).toBeLessThan(
        (await disclosure.boundingBox())!.y,
      )
      await expect(manage).toBeVisible()
      await expect(primary.getByRole('link')).toHaveText([
        'Overview',
        'Servers',
        'DNS',
        'Access',
        'Audit',
      ])
      await expect
        .poll(() =>
          sheet.evaluate((el) => getComputedStyle(el).backgroundColor),
        )
        .not.toBe('rgba(0, 0, 0, 0)')
      const chromeBackground = await page
        .locator('header')
        .evaluate((el) => getComputedStyle(el).backgroundColor)
      expect(
        await disclosure.evaluate((el) => getComputedStyle(el).backgroundColor),
      ).not.toBe(chromeBackground)
      await identities.click()
      await expect(sheet).not.toBeVisible()
    }
    await expect(page).toHaveURL(/\/identities$/)
    await expect(
      page.getByRole('heading', { name: 'Identities', exact: true }),
    ).toBeVisible()
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(width)
  })
}

for (const width of [375, 1440]) {
  test(`global Identities remains available without an environment at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 })
    await layoutFixture(page, 0)
    await page.goto('/')
    const header = page.getByRole('banner')
    if (width < 1024)
      await header
        .getByRole('button', { name: 'Open primary navigation' })
        .click()
    const navigation = width < 1024 ? page.getByRole('dialog') : header
    await navigation
      .getByRole('link', { name: 'Identities', exact: true })
      .click()
    await expect(page).toHaveURL(/\/identities$/)
    await expect(
      page.getByRole('heading', { name: 'Identities', exact: true }),
    ).toBeVisible()
  })
  test(`global identity navigation is hidden from non-administrators at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 })
    await layoutFixture(page, 1, false)
    await page.goto('/')
    const header = page.getByRole('banner')
    await expect(
      header.getByRole('button', { name: 'Open session menu' }),
    ).toBeVisible()
    await expect(
      header.getByRole('link', { name: 'Identities', exact: true }),
    ).toHaveCount(0)
    await header.getByRole('button', { name: 'Open session menu' }).click()
    await expect(
      header.getByRole('link', { name: 'Identities', exact: true }),
    ).toHaveCount(0)
    if (width < 1024) {
      await page.keyboard.press('Escape')
      await header
        .getByRole('button', { name: 'Open primary navigation' })
        .click()
      const global = page
        .getByRole('dialog')
        .getByRole('navigation', { name: 'Global navigation', exact: true })
      await expect(
        global.getByRole('button', {
          name: 'Environment Environment 1',
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        global.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
    }
  })
}

for (const isSystemAdmin of [true, false]) {
  test(`session menu capabilities stay identical across viewports for ${isSystemAdmin ? 'administrators' : 'members'}`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await layoutFixture(page, 1, isSystemAdmin)
    await page.goto('/')
    const trigger = page.getByRole('button', {
      name: 'Open session menu',
      exact: true,
    })
    await trigger.click()
    const menu = page.locator('[aria-label="Session menu"]')
    for (const width of [1440, 320, 375, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 })
      await expect(trigger).toHaveAttribute('aria-expanded', 'true')
      await expect(menu).toBeVisible()
      await expect
        .poll(async () => {
          const triggerBox = (await trigger.boundingBox())!
          const menuBox = (await menu.boundingBox())!
          return Math.abs(
            menuBox.x + menuBox.width - triggerBox.x - triggerBox.width,
          )
        })
        .toBeLessThanOrEqual(1)
      await expect(menu.getByRole('button')).toHaveText([
        'Change password',
        'Personal tokens',
        'Sign out',
      ])
      await expect(
        menu.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
    }
  })
}

for (const viewport of [
  { width: 375, height: 667 },
  { width: 1280, height: 500 },
]) {
  for (const surface of ['audit', 'zones', 'servers'] as const) {
    test(`${surface} keeps results reachable in document flow at ${viewport.width}x${viewport.height}`, async ({
      page,
    }) => {
      await page.setViewportSize(viewport)
      await layoutFixture(page)
      await page.goto(`/environments/${environmentId}/${surface}`)
      const result =
        surface === 'audit'
          ? page.getByText('audit-zone-19.test.', { exact: true })
          : surface === 'zones'
            ? page.getByText('host-19', { exact: true })
            : page.getByText('zone-19.test.', { exact: true })
      await result.scrollIntoViewIfNeeded()
      await expect(result).toBeInViewport({ ratio: 0.9 })
      await expect(page.getByRole('main')).toHaveCount(1)
      expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(0)
      if (surface !== 'audit') {
        const index = page.getByRole('navigation', {
          name: surface === 'zones' ? 'DNS zones' : 'Configured servers',
        })
        const indicator = index.getByRole('img').first()
        await expect(indicator).toHaveCSS('width', '8px')
        await expect(indicator).toHaveCSS('height', '8px')

        const metadata = index
          .locator('[data-slot="resource-index-metadata"]')
          .first()
        const items = metadata.locator(':scope > span')
        await expect(items).toHaveCount(surface === 'zones' ? 3 : 2)
        await expect(items.first()).toHaveCSS('text-align', 'left')
        await expect(items.last()).toHaveCSS('text-align', 'right')
        const positions = await metadata.evaluate((line) => {
          const { left, right, width } = line.getBoundingClientRect()
          const items = Array.from(line.children, (item) =>
            item.getBoundingClientRect(),
          )
          return {
            leftGap: items[0]!.left - left,
            rightGap: right - items.at(-1)!.right,
            centerOffset:
              items.length === 3
                ? items[1]!.left + items[1]!.width / 2 - (left + width / 2)
                : 0,
          }
        })
        expect(positions.leftGap).toBeCloseTo(0)
        expect(positions.rightGap).toBeCloseTo(0)
        expect(positions.centerOffset).toBeCloseTo(0, 0)

        const headerBottom = await page
          .locator('thead')
          .evaluate((head) => head.getBoundingClientRect().bottom)
        const rowTop = await page
          .locator('tbody tr')
          .first()
          .evaluate((row) => row.getBoundingClientRect().top)
        expect(rowTop).toBeGreaterThanOrEqual(headerBottom)
      }
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBe(viewport.width)
    })
  }
}

for (const viewport of [
  { width: 1280, height: 800 },
  { width: 375, height: 812 },
  { width: 768, height: 500 },
  { width: 320, height: 420 },
]) {
  test(`a long environment menu stays within its navigation surface at ${viewport.width}x${viewport.height}`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport)
    await layoutFixture(page, 40)
    await page.goto(`/environments/${environmentId}/audit`)
    if (viewport.width < 1024)
      await page
        .getByRole('button', { name: 'Open primary navigation' })
        .click()
    await page
      .getByRole('button', { name: 'Environment Environment 1', exact: true })
      .click()
    if (viewport.width < 1024) {
      const sheet = page.getByRole('dialog')
      const choices = sheet.getByRole('group', {
        name: 'Environment choices',
        exact: true,
      })
      await expect(choices).toBeVisible()
      await expect(
        page.getByLabel('Environment menu', { exact: true }),
      ).toHaveCount(0)
      await expect(choices.getByRole('button')).toHaveCount(40)
      const lastChoice = choices.getByRole('button', {
        name: 'Environment 40',
        exact: true,
      })
      await lastChoice.scrollIntoViewIfNeeded()
      await expect(lastChoice).toBeInViewport({ ratio: 1 })
      const management = sheet.getByRole('link', {
        name: 'Manage environments',
        exact: true,
      })
      await expect(choices.getByRole('link')).toHaveCount(0)
      await management.scrollIntoViewIfNeeded()
      await expect(management).toBeInViewport({ ratio: 1 })
      await sheet
        .getByRole('button', { name: 'Environment Environment 1', exact: true })
        .click()
      await expect(choices).not.toBeVisible()
      await expect(management).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(sheet).not.toBeVisible()
    } else {
      const panel = page.getByLabel('Environment menu', { exact: true })
      const management = panel.getByRole('link', {
        name: 'Manage environments',
        exact: true,
      })
      await management.scrollIntoViewIfNeeded()
      await expect(management).toBeInViewport({ ratio: 1 })
      const box = (await panel.boundingBox())!
      const triggerBox = (await page
        .getByRole('button', { name: 'Environment Environment 1', exact: true })
        .boundingBox())!
      expect(box.y).toBeGreaterThanOrEqual(43)
      expect(box.y + box.height).toBeLessThanOrEqual(viewport.height)
      expect(box.x).toBeGreaterThanOrEqual(0)
      expect(box.x + box.width).toBeLessThanOrEqual(viewport.width)
      expect(
        Math.abs(box.x + box.width - triggerBox.x - triggerBox.width),
      ).toBeLessThanOrEqual(1)
      await management.focus()
      await page.keyboard.press('Escape')
      await expect(panel).not.toBeVisible()
    }
    expect(await page.evaluate(() => window.scrollY)).toBe(0)
  })
}

for (const isSystemAdmin of [true, false]) {
  test(`sheet environment selection and management work for ${isSystemAdmin ? 'administrators' : 'members'}`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 375, height: 812 })
    await layoutFixture(page, 2, isSystemAdmin)
    await page.goto(`/environments/${environmentId}/audit`)
    const menu = page.getByRole('button', {
      name: 'Open primary navigation',
      exact: true,
    })
    await menu.click()
    const sheet = page.getByRole('dialog')
    await sheet
      .getByRole('button', { name: 'Environment Environment 1', exact: true })
      .click()
    await sheet
      .getByRole('button', { name: 'Environment 2', exact: true })
      .click()
    await expect(sheet).not.toBeVisible()
    await expect(page).toHaveURL(
      /\/environments\/11111111-1111-4111-8111-000000000001$/,
    )
    await menu.click()
    await expect(
      sheet.getByRole('group', { name: 'Environment choices', exact: true }),
    ).not.toBeVisible()
    await sheet
      .getByRole('link', { name: 'Manage environments', exact: true })
      .click()
    await expect(sheet).not.toBeVisible()
    await expect(page).toHaveURL(/\/environments$/)
  })
}

test('ordinary list tables scroll horizontally inside the results on mobile', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 667 })
  await layoutFixture(page)
  await page.route('**/api/v1/users**', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: '33333333-3333-4333-8333-333333333333',
            display_name: 'Example reviewer',
            email: 'reviewer@example.test',
            status: 'active',
            identity_provider: 'local',
            must_change_password: false,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ],
        total: 1,
        limit: 20,
        offset: 0,
      },
    }),
  )
  for (const path of ['groups', 'service-accounts'])
    await page.route(`**/api/v1/${path}*`, (route) =>
      route.fulfill({ json: { items: [], total: 0, limit: 20, offset: 0 } }),
    )
  await page.goto('/identities')
  await expect(
    page.getByRole('cell', { name: /Example reviewer/ }),
  ).toBeVisible()
  const headBottom = await page
    .locator('thead')
    .evaluate((head) => head.getBoundingClientRect().bottom)
  const firstRowTop = await page
    .locator('tbody tr')
    .first()
    .evaluate((row) => row.getBoundingClientRect().top)
  expect(firstRowTop).toBeGreaterThanOrEqual(headBottom)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
  const scrollport = await page.getByRole('table').evaluate((table) => {
    let parent = table.parentElement
    while (parent && getComputedStyle(parent).overflowX !== 'auto')
      parent = parent.parentElement
    return parent
      ? { width: parent.clientWidth, contentWidth: parent.scrollWidth }
      : null
  })
  expect(scrollport?.width).toBeLessThanOrEqual(375)
  expect(scrollport!.contentWidth).toBeGreaterThan(scrollport!.width)
  await page
    .getByRole('button', { name: 'Disable', exact: true })
    .scrollIntoViewIfNeeded()
  await expect(
    page.getByRole('button', { name: 'Disable', exact: true }),
  ).toBeInViewport()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
})

test('the compact DNS index can clear an active search', async ({ page }) => {
  await layoutFixture(page)
  await page.goto(`/environments/${environmentId}/zones`)
  const search = page.getByRole('searchbox', { name: 'Zone search' })
  await search.fill('zone-19')
  const clear = page.getByRole('button', { name: 'Clear', exact: true })
  await expect(clear).toBeEnabled()
  await clear.click()
  await expect(search).toHaveValue('')
})

test('roomy desktop keeps table headers and page controls fixed while rows scroll', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 900 })
  await layoutFixture(page)
  await page.goto(`/environments/${environmentId}/zones`)
  const header = page.getByRole('columnheader', { name: /^Name/ })
  const search = page.getByRole('searchbox', { name: 'Search', exact: true })
  const lastRow = page.getByText('host-19', { exact: true })
  await expect(header).toBeVisible()
  await expect(search).toBeVisible()
  await expect(lastRow).toBeVisible()
  const beforeHeader = (await header.boundingBox())!
  const beforeSearch = (await search.boundingBox())!
  await lastRow.scrollIntoViewIfNeeded()
  const afterHeader = (await header.boundingBox())!
  const afterSearch = (await search.boundingBox())!
  expect(afterHeader.y).toBe(beforeHeader.y)
  expect(afterSearch.y).toBe(beforeSearch.y)
  expect(await page.evaluate(() => window.scrollY)).toBe(0)
})

test('tooltips follow the pointer within a single DNS tile or ring slice', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 1000 })
  await layoutFixture(page)
  await page.goto(`/environments/${environmentId}`)
  for (const [name, shape] of [
    [/Proportional treemap/, '[data-treemap-tile="A"] rect'],
    [/Zone distribution by DNS provider/, '.recharts-sector'],
  ] as const) {
    const chart = page.getByRole('img', { name })
    const target = chart.locator(shape).first()
    await target.scrollIntoViewIfNeeded()
    const box = (await target.boundingBox())!
    const x = box.x + box.width / 2 - 16
    await page.mouse.move(x, box.y + 8)
    const tooltip = chart.locator('.recharts-tooltip-wrapper')
    await expect(tooltip).toBeVisible()
    const before = (await tooltip.boundingBox())!
    await page.mouse.move(x + 12, box.y + 11)
    await expect
      .poll(async () => (await tooltip.boundingBox())?.x)
      .toBeCloseTo(before.x + 12, 0)
    expect((await tooltip.boundingBox())!.y).toBeCloseTo(before.y + 3, 0)
  }
})

test('write charts preview the whole band and shade matches from the legend', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 1000 })
  await layoutFixture(page)
  await page.goto(`/environments/${environmentId}`)
  const daily = page.getByRole('application', {
    name: /Daily administrative writes/,
  })
  const succeeded = page.getByRole('button', { name: /^Succeeded/ })
  const failed = page.getByRole('button', { name: /^Failed/ })
  const bars = daily.locator('.recharts-bar-rectangle path')
  await expect(bars).toHaveCount(3)
  await daily.scrollIntoViewIfNeeded()
  const tooltip = page.getByRole('status').filter({ hasText: 'UTC' })
  await daily.focus()
  await expect(tooltip).toContainText('2025-12-12')
  await daily.press('ArrowRight')
  await expect(tooltip).toContainText('2025-12-13')
  await daily.press('ArrowLeft')
  await expect(tooltip).toContainText('2025-12-12')
  const last = (await bars.last().boundingBox())!
  await page.mouse.move(last.x + last.width / 2, last.y - 10)
  await expect(tooltip).toContainText('2025-12-31')
  await expect(bars.first()).toHaveAttribute('fill-opacity', '0.22')
  await expect(succeeded).not.toContainClass('bg-surface-muted')
  await expect(failed).not.toContainClass('bg-surface-muted')
  await bars.last().hover()
  await expect(failed).not.toContainClass('bg-surface-muted')
  await bars.first().hover()
  await expect(bars.last()).toHaveAttribute('fill-opacity', '0.22')
  await expect(succeeded).not.toContainClass('bg-surface-muted')
  await succeeded.hover()
  await expect(succeeded).toContainClass('bg-surface-muted')
  await expect(daily.locator('.recharts-reference-area-rect')).toHaveCount(2)
  await failed.hover()
  await expect(daily.locator('.recharts-reference-area-rect')).toHaveCount(1)

  const resources = page.getByRole('img', {
    name: /grouped by target resource/,
  })
  const records = resources.locator('[data-category-bar="records"]')
  const zones = resources.locator('[data-category-bar="zones"]')
  const row = (await records.boundingBox())!
  await page.mouse.move(row.x + row.width + 10, row.y + row.height / 2)
  await expect(resources.locator('.recharts-tooltip-wrapper')).toContainText(
    'Records',
  )
  await expect(page.getByRole('button', { name: /^Records 4/ })).toContainClass(
    'bg-surface-muted',
  )
  await expect(zones).toHaveAttribute('fill-opacity', '0.22')
  await records.hover()
  await expect(resources.locator('.recharts-tooltip-wrapper')).toContainText(
    'Writes',
  )
  await expect(zones).toHaveAttribute('fill-opacity', '0.22')
  await page.getByRole('button', { name: /^Zones 16/ }).hover()
  const band = resources.locator('.recharts-reference-area-rect')
  await expect(band).toBeVisible()
  const zone = (await zones.boundingBox())!
  const shade = (await band.boundingBox())!
  expect(shade.y + shade.height / 2).toBeCloseTo(zone.y + zone.height / 2, 0)
})

for (const { layout, ...viewport } of [
  { width: 1920, height: 1080, layout: 'wide' },
  { width: 1440, height: 1000, layout: 'desktop' },
  { width: 1280, height: 900, layout: 'desktop' },
  { width: 1024, height: 900, layout: 'desktop' },
  { width: 768, height: 900, layout: 'tablet' },
  { width: 375, height: 667, layout: 'phone' },
  { width: 320, height: 667, layout: 'phone' },
]) {
  test(`dashboard has one operational summary and bounded layout at ${viewport.width}px`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport)
    await layoutFixture(page)
    await page.goto(`/environments/${environmentId}`)
    await expect(
      page.getByRole('heading', { name: 'Environment 1', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('link', { name: 'View audit', exact: true }),
    ).toHaveCount(1)
    await expect(
      page.getByRole('link', { name: 'Open DNS workbench', exact: true }),
    ).toHaveAttribute('href', `/environments/${environmentId}/zones`)
    await expect(
      page.getByRole('heading', {
        name: 'Administrative writes',
        exact: true,
      }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', {
        name: 'Administrative writes by resource',
        exact: true,
      }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', {
        name: 'Zones by configured server',
        exact: true,
      }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Records by DNS type', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Zones by provider', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Zone kinds', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'DNSSEC posture', exact: true }),
    ).toBeVisible()
    const treemap = page.getByRole('img', {
      name: 'Proportional treemap of DNS records by type',
      exact: true,
    })
    const treemapBox = (await treemap.boundingBox())!
    const tiles = await treemap.locator('[data-treemap-tile] rect').all()
    expect(tiles.length).toBeGreaterThanOrEqual(3)
    for (const tile of tiles) {
      const box = (await tile.boundingBox())!
      expect(box.x).toBeGreaterThanOrEqual(treemapBox.x - 0.5)
      expect(box.y).toBeGreaterThanOrEqual(treemapBox.y - 0.5)
      expect(box.x + box.width).toBeLessThanOrEqual(
        treemapBox.x + treemapBox.width + 0.5,
      )
      expect(box.y + box.height).toBeLessThanOrEqual(
        treemapBox.y + treemapBox.height + 0.5,
      )
    }
    const aBox = (await treemap
      .locator('[data-treemap-tile="A"] rect')
      .boundingBox())!
    const txtBox = (await treemap
      .locator('[data-treemap-tile="TXT"] rect')
      .boundingBox())!
    const caaBox = (await treemap
      .locator('[data-treemap-tile="CAA"] rect')
      .boundingBox())!
    expect(aBox.width * aBox.height).toBeGreaterThan(
      txtBox.width * txtBox.height,
    )
    expect(txtBox.width * txtBox.height).toBeGreaterThan(
      caaBox.width * caaBox.height,
    )
    if (viewport.width >= 1280) {
      await treemap.locator('[data-treemap-tile="TXT"] rect').hover()
      const tooltipWrapper = treemap.locator('.recharts-tooltip-wrapper')
      await expect(tooltipWrapper).toContainText('TXT')
      await expect(tooltipWrapper).toContainText('Records')
      await expect(
        tooltipWrapper.getByText('35', { exact: true }),
      ).toBeVisible()

      const providerDonut = page.getByRole('img', {
        name: 'Zone distribution by DNS provider',
      })
      const providerSector = providerDonut.locator('.recharts-sector').first()
      const providerSectorBox = (await providerSector.boundingBox())!
      await providerSector.hover({
        position: { x: Math.round(providerSectorBox.width / 2), y: 8 },
      })
      await expect(
        providerDonut.locator('.recharts-tooltip-wrapper'),
      ).toContainText('Zones')
    }

    const sectionLayout = (name: string) =>
      page.getByRole('heading', { name, exact: true }).evaluate((heading) => {
        const section = heading.closest('section')!
        const bounds = heading.getBoundingClientRect()
        const plot = section
          .querySelector('[role="img"], [role="application"]')!
          .getBoundingClientRect()
        const { left, width } = section.getBoundingClientRect()
        return {
          top: bounds.top,
          width,
          style: {
            height: bounds.height,
            fontSize: getComputedStyle(heading).fontSize,
            titleInset: bounds.left - left,
            plotInset: plot.left - left,
          },
        }
      })
    const writes = await sectionLayout('Administrative writes')
    const resources = await sectionLayout('Administrative writes by resource')
    expect(writes.width).toBeCloseTo(resources.width, 0)
    expect(writes.top === resources.top).toBe(
      layout === 'wide' || layout === 'desktop',
    )

    const records = await sectionLayout('Records by DNS type')
    const provider = await sectionLayout('Zones by provider')
    expect(provider.style).toEqual(records.style)
    if (layout === 'wide') {
      expect(records.top).toBe(provider.top)
      expect(records.width).toBeCloseTo(writes.width, 0)
    } else {
      expect(provider.top).toBeGreaterThan(records.top)
    }
    for (const name of ['Zone kinds', 'DNSSEC posture']) {
      const ring = await sectionLayout(name)
      expect(ring.style).toEqual(records.style)
      expect(ring.width).toBeCloseTo(provider.width, 0)
      expect(ring.top === provider.top).toBe(layout !== 'phone')
    }

    const truncatedLegends = await page.evaluate(() =>
      Array.from(document.querySelectorAll('button span.truncate'))
        .filter((el) => el.scrollWidth > el.clientWidth + 1)
        .map((el) => el.textContent),
    )
    expect(truncatedLegends).toEqual([])
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(viewport.width)
    const rail = page.getByRole('complementary')
    const railLeft = (await rail.boundingBox())!.x
    const activityHeading = rail.getByRole('heading', {
      name: 'Recent activity',
      exact: true,
    })
    expect((await activityHeading.boundingBox())!.x - railLeft).toBe(16)
    if (viewport.width >= 1280) {
      const aside = await page.getByRole('complementary').boundingBox()
      expect(aside!.y).toBe(44)
      expect(aside!.y + aside!.height).toBe(viewport.height)
    }
  })
}
