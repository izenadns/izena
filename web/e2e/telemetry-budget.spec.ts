import {
  mockApplicationReads,
  environmentId,
  environmentList,
} from './helpers/application'
import {
  directoryPage,
  zoneDirectory,
  primaryServer,
  serverCensus,
} from './helpers/dns'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { expect, test, type Page } from '@playwright/test'
import { zoneCapabilities } from './helpers/dns-capabilities'
import { openZoneActions } from './helpers/zone-actions'

const serverId = '22222222-2222-4222-8222-222222222222'

const server = { ...primaryServer, id: serverId, name: 'Primary' }

async function telemetryFixture(page: Page, total = 1) {
  // Measure startup reads without cache-age-triggered refetches.
  await page.clock.setFixedTime(new Date('2026-01-01T00:00:00Z'))
  await mockApplicationReads(page, true)
  const requests: string[] = []
  const environments = environmentList(total)
  page.on('request', (request) => {
    const { pathname } = new URL(request.url())
    if (
      request.method() === 'GET' &&
      pathname.startsWith('/api/v1/environments')
    )
      requests.push(pathname)
  })
  await page.route('**/api/v1/environments/**', (route) => {
    const url = new URL(route.request().url())
    if (
      route.request().method() === 'DELETE' &&
      /^\/api\/v1\/environments\/[^/]+$/.test(url.pathname)
    ) {
      const id = url.pathname.split('/').at(-1)
      const index = environments.findIndex(
        (environment) => environment.id === id,
      )
      expect(index).toBeGreaterThanOrEqual(0)
      environments.splice(index, 1)
      return route.fulfill({ status: 204 })
    }
    return route.fallback()
  })
  await mockEnvironmentCatalog(page, environments)
  return requests
}

async function dnsFixture(page: Page, zoneCount: number, total = 1) {
  const requests = await telemetryFixture(page, total)
  const zones = Array.from({ length: zoneCount }, (_, index) => ({
    role: 'owner',
    id: `zone-${index}.test.`,
    name: `zone-${index}.test.`,
    kind: 'native',
    rrsets: [],
    dnssec: index % 2 === 0,
  }))
  await page.route('**/api/v1/environments/**', (route) => {
    const url = new URL(route.request().url())
    if (url.pathname.endsWith('/census')) {
      const signed = zones.filter((zone) => zone.dnssec).length
      return route.fulfill({
        json: serverCensus(server, {
          signed,
          unsigned: zones.length - signed,
          unknown: 0,
        }),
      })
    }
    if (url.pathname.endsWith('/servers'))
      return route.fulfill({
        json: {
          items: [server],
          total: 1,
          limit: 100,
          offset: 0,
        },
      })
    if (zoneDirectory(url))
      return route.fulfill({ json: directoryPage(serverId, zones) })
    if (/\/servers\/[^/]+\/zones$/.test(url.pathname))
      return route.fulfill({ json: { items: zones } })
    if (/\/zones\/[^/]+$/.test(url.pathname))
      return route.fulfill({
        json: {
          ...zones[0],
          zone_context: 'A'.repeat(43),
          capabilities: zoneCapabilities('native'),
        },
      })
    if (/\/servers\/[^/]+$/.test(url.pathname))
      return route.fulfill({ json: server })
    return route.fallback()
  })
  return requests
}

test('directory and shell avoid unnecessary activity and DNS reads', async ({
  page,
}) => {
  const requests = await dnsFixture(page, 1000)
  await page.goto('/environments')
  await expect(
    page.getByRole('heading', { name: 'Environments', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(
    requests.filter(
      (path) => path.includes('/zones') || path.includes('/census'),
    ),
  ).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(6)
  requests.length = 0
  await page.route(`**/api/v1/environments/${environmentId}/grants`, (route) =>
    route.fulfill({ json: [] }),
  )
  await page.goto(`/environments/${environmentId}/access`)
  await expect(
    page.getByRole('heading', { name: 'Access', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(
    requests.filter(
      (path) => path.includes('/zones') || path.includes('/census'),
    ),
  ).toEqual([])
  expect(requests.filter((path) => path.includes('/audit-'))).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(8)
})

test('overview and workbench issue bounded reads with 1000 zones', async ({
  page,
}) => {
  const zones = 1000
  const requests = await dnsFixture(page, zones)
  await page.goto(`/environments/${environmentId}`)
  await expect(
    page.getByRole('heading', { name: 'Environment 1', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(requests.filter((path) => path.endsWith('/dnssec')).length).toBe(0)
  expect(requests.filter((path) => path.includes('/servers'))).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(6)
  await expect(
    page.getByRole('img', {
      name: 'Zone distribution by kind',
      exact: true,
    }),
  ).toContainText(String(zones))
  requests.length = 0
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(
    page.getByRole('button', { name: /zone-0.test./ }).first(),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  const actions = await openZoneActions(page)
  await expect(
    actions.getByRole('button', { name: 'Refresh zone', exact: true }),
  ).toBeEnabled()
  expect(requests.filter((path) => path.endsWith('/dnssec'))).toHaveLength(0)
  expect(requests.filter((path) => path.endsWith('/zones'))).toEqual([
    `/api/v1/environments/${environmentId}/zones`,
  ])
  expect(requests.length).toBeLessThanOrEqual(8)
})

test.describe('compact audit timestamps', () => {
  test.use({ timezoneId: 'America/Los_Angeles', locale: 'en-GB' })

  test('overview and both inspectors display UTC outside the UTC timezone', async ({
    page,
  }) => {
    await dnsFixture(page, 1)
    await page.route('**/audit-events?*', (route) =>
      route.fulfill({
        json: {
          items: [
            {
              id: '33333333-3333-4333-8333-333333333333',
              environment_id: environmentId,
              server_id: serverId,
              zone_id: 'zone-0.test.',
              actor_kind: 'system',
              action: 'zone.update',
              resource_type: 'zone',
              resource_name: 'zone-0.test.',
              status: 'succeeded',
              created_at: '2026-01-01T23:30:00Z',
              details: {},
            },
          ],
          next_cursor: null,
        },
      }),
    )
    for (const path of [
      `/environments/${environmentId}`,
      `/environments/${environmentId}/servers?server=${serverId}`,
      `/environments/${environmentId}/zones?server=${serverId}&zone=zone-0.test.`,
    ]) {
      await page.goto(path)
      await expect(page.getByText('23:30 UTC', { exact: true })).toBeVisible()
    }
  })
})

test('directory pagination reads only environment metadata', async ({
  page,
}) => {
  const requests = await dnsFixture(page, 1000, 21)
  await page.goto('/environments')
  await expect(
    page.getByRole('cell', { name: 'Environment 20', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(
    requests.filter((path) =>
      /\/(servers|grants|zones|census|audit-events)$/.test(path),
    ),
  ).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(6)
  requests.length = 0
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('cell', { name: 'Environment 21', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(
    requests.filter((path) =>
      /\/(servers|grants|zones|census|audit-events)$/.test(path),
    ),
  ).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(2)

  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Delete environment', exact: true })
    .click()
  await expect(page.getByRole('dialog')).not.toBeVisible()
  await expect(
    page
      .getByRole('table', { name: 'Environments' })
      .getByText('Environment 1', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('cell', { name: 'Environment 20', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('row').filter({ has: page.locator('td') }),
  ).toHaveCount(20)
  await expect(
    page.getByText('Showing 1–20 of 20', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('cell', { name: 'Environment 21', exact: true }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Next', exact: true }),
  ).toBeDisabled()
})

test('overview reads census without live server fan-out and keeps incomplete totals unknown', async ({
  page,
}) => {
  const requests = await dnsFixture(page, 10)
  const auditLimits: number[] = []
  await page.route(`**/api/v1/environments/${environmentId}/census`, (route) =>
    route.fulfill({
      json: {
        refresh_pending: false,
        collected_at: '2026-01-01T00:00:00Z',
        servers: Array.from({ length: 1000 }, (_, index) => ({
          id: `22222222-2222-4222-8222-${String(index).padStart(12, '0')}`,
          name: `Server ${index}`,
          provider: 'fixture-dns',
          provider_name: 'Fixture DNS',
          test_status: index === 999 ? 'failed' : 'passed',
          test_code: index === 999 ? 'timeout' : 'ok',
          zones_read: index !== 999,
          incomplete: false,
          zone_count: index === 999 ? null : 10,
          record_count: index === 999 ? null : 50,
          record_model: index === 999 ? null : 'rrsets',
        })),
        zones: {
          complete: false,
          dnssec: { signed: 5000, unsigned: 4990, unknown: 0 },
          by_provider: [{ key: 'fixture-dns', count: 9990 }],
          by_kind: [{ key: 'native', count: 9990 }],
        },
        records: {
          complete: false,
          models: ['rrsets'],
          by_type: [{ type: 'A', count: 49950 }],
        },
        audit_activity: [],
        audit_by_resource: [],
      },
    }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/audit-events?*`,
    (route) => {
      auditLimits.push(
        Number(new URL(route.request().url()).searchParams.get('limit')),
      )
      return route.fulfill({ json: { items: [], next_cursor: null } })
    },
  )
  await page.goto(`/environments/${environmentId}`)
  const serversPanel = page
    .locator('section')
    .filter({
      has: page.getByRole('heading', {
        name: 'Zones by configured server',
        exact: true,
      }),
    })
    .last()
  await expect(
    serversPanel.getByText('+940 more configured connections', { exact: true }),
  ).toBeVisible()
  await expect(
    serversPanel.getByText('Server 999', { exact: true }),
  ).toBeVisible()
  await expect(serversPanel.getByText('Unreachable')).toBeVisible()
  await expect(serversPanel.getByRole('link')).toHaveCount(0)
  await page.waitForLoadState('networkidle')
  expect(auditLimits).toEqual([12])
  expect(requests.filter((path) => path.endsWith('/census'))).toHaveLength(1)
  expect(requests.filter((path) => path.includes('/servers'))).toEqual([])
  expect(requests.filter((path) => path.endsWith('/zones'))).toHaveLength(0)
  expect(requests.filter((path) => path.endsWith('/dnssec')).length).toBe(0)
})

test('distinguishes unsupported, unavailable and pending directory signing without extra reads', async ({
  page,
}) => {
  await dnsFixture(page, 1)
  await page.route(`**/api/v1/environments/${environmentId}/census`, (route) =>
    route.fulfill({
      json: serverCensus(server, { signed: 0, unsigned: 0, unknown: 1 }),
    }),
  )
  const unsignedUnknown = {
    role: 'owner',
    id: 'zone-0.test.',
    name: 'zone-0.test.',
    kind: 'native',
    rrsets: [],
    dnssec: null,
  }
  const directoryZones = [
    unsignedUnknown,
    {
      ...unsignedUnknown,
      id: 'failed',
      name: 'failed.test.',
      dnssec_unavailable: true,
    },
    {
      ...unsignedUnknown,
      id: 'pending',
      name: 'pending.test.',
      dnssec_deferred: true,
    },
  ]
  await page.route(zoneDirectory, (route) =>
    route.fulfill({ json: directoryPage(serverId, directoryZones) }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/zone-0.test.`,
    (route) =>
      route.fulfill({
        json: {
          ...unsignedUnknown,
          zone_context: 'A'.repeat(43),
          capabilities: {
            ...zoneCapabilities('native'),
            dnssec: {
              inspect: false,
              key_metadata: false,
              signing: 'unsupported',
            },
          },
        },
      }),
  )
  await page.goto(`/environments/${environmentId}`)
  const dnssecRing = page.getByRole('img', {
    name: 'Zone distribution by DNSSEC signing state',
    exact: true,
  })
  await expect(dnssecRing).toContainText('0')
  await expect(dnssecRing).not.toContainText('0%')
  await expect(
    page.getByRole('button', { name: /Unknown.*1.*100%/ }),
  ).toBeVisible()
  await page.goto(`/environments/${environmentId}/zones`)
  for (const [index, label] of [
    'DNSSEC unsupported',
    'DNSSEC unavailable',
    'DNSSEC pending',
  ].entries()) {
    const entry = page.getByRole('button', {
      name: new RegExp(directoryZones[index]!.name),
    })
    await expect(entry).toContainText(label)
    await expect(entry).not.toContainText('Unsigned')
    await expect(
      entry.getByRole('img', { name: label, exact: true }),
    ).toBeVisible()
  }
  const reads = (await page.requests()).filter((request) =>
    /\/servers\/[^/]+\/zones\//.test(new URL(request.url()).pathname),
  )
  expect(reads.map((request) => new URL(request.url()).pathname)).toEqual([
    `/api/v1/environments/${environmentId}/servers/${serverId}/zones/zone-0.test.`,
  ])
})

test('explicit connection recheck restores failed workbench visibility without waiting for monitoring', async ({
  page,
}) => {
  const requests = await dnsFixture(page, 1)
  let recovered = false
  await page.route(zoneDirectory, (route) =>
    recovered
      ? route.fallback()
      : route.fulfill({
          json: { ...directoryPage(serverId, []), complete: false },
        }),
  )
  const server = () => ({
    ...primaryServer,
    id: serverId,
    last_test_status: recovered ? 'passed' : 'failed',
    last_test_code: recovered ? 'ok' : 'timeout',
  })
  await page.route(
    `**/api/v1/environments/${environmentId}/servers?*`,
    (route) =>
      route.fulfill({
        json: { items: [server()], total: 1, limit: 100, offset: 0 },
      }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}`,
    (route) => route.fulfill({ json: server() }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}/test`,
    (route) => {
      expect(route.request().method()).toBe('POST')
      recovered = true
      return route.fulfill({
        json: {
          status: 'passed',
          code: 'ok',
          detail: 'Provider answered.',
          daemon_type: 'authoritative',
          version: '5.0.0',
        },
      })
    },
  )
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(
    page.getByRole('heading', { name: 'No DNS server is available' }),
  ).toBeVisible()
  expect(
    requests.filter((path) => /\/servers\/[^/]+\/zones$/.test(path)),
  ).toEqual([])
  await page
    .getByRole('link', { name: 'Review connections', exact: true })
    .click()
  const indexRow = page
    .getByRole('navigation', { name: 'Configured servers' })
    .getByRole('button', { name: /Primary DNS/ })
  await expect(indexRow.getByText('Unreachable', { exact: true })).toBeVisible()
  await expect(
    indexRow.getByText('Checked just now', { exact: true }),
  ).toBeVisible()
  await indexRow.click()
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(page.getByText('Connection passed')).toBeVisible()
  await page.getByRole('link', { name: 'DNS', exact: true }).click()
  await expect(
    page.getByRole('button', { name: /zone-0.test./ }).first(),
  ).toBeVisible()
  expect(
    requests.filter(
      (path) => path === `/api/v1/environments/${environmentId}/zones`,
    ).length,
  ).toBeGreaterThan(0)
})
