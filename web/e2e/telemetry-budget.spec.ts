import { expect, test, type Page } from '@playwright/test'
import { zoneCapabilities } from './helpers/dns-capabilities'
import { openZoneActions } from './helpers/zone-actions'

const environmentId = '11111111-1111-4111-8111-111111111111'
const serverId = '22222222-2222-4222-8222-222222222222'

async function telemetryFixture(page: Page, zoneCount: number, total = 1) {
  // Measure startup reads without cache-age-triggered refetches.
  await page.clock.setFixedTime(new Date('2026-01-01T00:00:00Z'))
  const requests: string[] = []
  const environments = Array.from({ length: total }, (_, index) => ({
    id:
      index === 0
        ? environmentId
        : `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
    name: `Environment ${index + 1}`,
    role: 'owner',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }))
  const zones = Array.from({ length: zoneCount }, (_, index) => ({
    role: 'owner',
    id: `zone-${index}.test.`,
    name: `zone-${index}.test.`,
    kind: 'native',
    rrsets: [],
    dnssec: index % 2 === 0,
  }))
  await page.route('**/api/v1/**', (route) => {
    if (
      new URL(route.request().url()).pathname.endsWith('/audit-filter-choices')
    )
      return route.fulfill({ json: { items: [], next_cursor: null } })
    const url = new URL(route.request().url())
    if (
      route.request().method() === 'GET' &&
      url.pathname.startsWith('/api/v1/environments')
    )
      requests.push(url.pathname)
    if (url.pathname === '/api/v1/system/capabilities')
      return route.fulfill({ json: { is_system_admin: true } })
    if (url.pathname.endsWith('/session'))
      return route.fulfill({
        json: {
          user_id: environmentId,
          email: 'admin@example.test',
          display_name: 'Admin',
          identity_provider: 'local',
          password_change_required: false,
          csrf_token: 'csrf',
          password_policy: { min_length: 12, max_length: 72 },
        },
      })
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
    if (url.pathname === '/api/v1/environments') {
      const limit = Number(url.searchParams.get('limit') ?? 20)
      const offset = Number(url.searchParams.get('offset') ?? 0)
      return route.fulfill({
        json: {
          items: environments.slice(offset, offset + limit),
          total: environments.length,
          limit,
          offset,
        },
      })
    }
    if (url.pathname.endsWith('/census')) {
      const signed = zones.filter((zone) => zone.dnssec === true).length
      const unsigned = zones.filter((zone) => zone.dnssec === false).length
      const unknown = zones.length - signed - unsigned
      return route.fulfill({
        json: {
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
              record_count: 0,
              record_model: 'rrsets',
            },
          ],
          zones: {
            complete: true,
            dnssec: { signed, unsigned, unknown },
            by_provider: zones.length
              ? [{ key: 'powerdns-authoritative', count: zones.length }]
              : [],
            by_kind: zones.length
              ? [{ key: 'native', count: zones.length }]
              : [],
          },
          records: {
            complete: true,
            models: ['rrsets'],
            by_type: [],
          },
          audit_activity: Array.from({ length: 20 }, (_, index) => ({
            day: `2025-12-${String(index + 12).padStart(2, '0')}`,
            succeeded: 0,
            failed: 0,
            started: 0,
            total: 0,
          })),
          audit_by_resource: [],
        },
      })
    }
    if (url.pathname.endsWith('/servers'))
      return route.fulfill({
        json: {
          items: [
            {
              role: 'owner',
              id: serverId,
              environment_id: environmentId,
              name: 'Primary',
              provider: 'powerdns-authoritative',
              provider_name: 'PowerDNS Authoritative',
              settings: {
                base_url: 'https://dns.example.test',
                server_id: 'localhost',
              },
              credential_configured: true,
              configured_fields: ['base_url', 'server_id', 'api_key'],
              last_test_status: 'passed',
            },
          ],
          total: 1,
          limit: 100,
          offset: 0,
        },
      })
    if (/\/servers\/[^/]+\/zones$/.test(url.pathname))
      return route.fulfill({ json: { items: zones } })
    if (url.pathname.endsWith('/dnssec'))
      return route.fulfill({ json: { enabled: false, keys: [] } })
    if (/\/zones\/[^/]+$/.test(url.pathname))
      return route.fulfill({
        json: { ...zones[0], capabilities: zoneCapabilities('native') },
      })
    if (/\/servers\/[^/]+$/.test(url.pathname))
      return route.fulfill({
        json: {
          role: 'owner',
          id: serverId,
          name: 'Primary',
          provider: 'powerdns-authoritative',
          provider_name: 'PowerDNS Authoritative',
          settings: {
            base_url: 'https://dns.example.test',
            server_id: 'localhost',
          },
          credential_configured: true,
          configured_fields: ['base_url', 'server_id', 'api_key'],
          environment_id: environmentId,
          last_test_status: 'passed',
        },
      })
    if (url.pathname.endsWith('/audit-events'))
      return route.fulfill({ json: { items: [], next_cursor: null } })
    if (/\/environments\/[^/]+$/.test(url.pathname))
      return route.fulfill({ json: environments[0] })
    return route.fulfill({ json: [] })
  })
  return requests
}

test('directory and shell issue no DNS reads', async ({ page }) => {
  const requests = await telemetryFixture(page, 1000)
  await page.goto('/environments')
  await expect(
    page.getByRole('heading', { name: 'Environments', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(requests.filter((path) => path.includes('/zones'))).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(6)
  requests.length = 0
  await page.goto(`/environments/${environmentId}/access`)
  await expect(
    page.getByRole('heading', { name: 'Access', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(requests.filter((path) => path.includes('/zones'))).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(8)
})

for (const zones of [10, 100, 1000]) {
  test(`overview and workbench avoid per-zone DNSSEC requests for ${zones} zones`, async ({
    page,
  }) => {
    const requests = await telemetryFixture(page, zones)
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
    expect(requests.length).toBeLessThanOrEqual(8)
  })
}

test.describe('compact audit timestamps', () => {
  test.use({ timezoneId: 'America/Los_Angeles', locale: 'en-GB' })

  test('overview and both inspectors display UTC outside the UTC timezone', async ({
    page,
  }) => {
    await telemetryFixture(page, 1)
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
  const requests = await telemetryFixture(page, 1000, 21)
  await page.goto('/environments')
  await expect(
    page.getByRole('cell', { name: 'Environment 20', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(
    requests.filter((path) => /\/(servers|grants|zones)$/.test(path)),
  ).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(6)
  requests.length = 0
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('cell', { name: 'Environment 21', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(
    requests.filter((path) => /\/(servers|grants|zones)$/.test(path)),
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
  const requests = await telemetryFixture(page, 10)
  const auditLimits: number[] = []
  await page.route(`**/api/v1/environments/${environmentId}/census`, (route) =>
    route.fulfill({
      json: {
        refresh_pending: false,
        collected_at: '2026-01-01T00:00:00Z',
        servers: Array.from({ length: 1000 }, (_, index) => ({
          id: `22222222-2222-4222-8222-${String(index).padStart(12, '0')}`,
          name: `Server ${index}`,
          provider: 'powerdns-authoritative',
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
          by_provider: [{ key: 'powerdns-authoritative', count: 9990 }],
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
  expect(requests.filter((path) => path.includes('/servers'))).toEqual([])
  expect(requests.filter((path) => path.endsWith('/zones'))).toHaveLength(0)
  expect(requests.filter((path) => path.endsWith('/dnssec')).length).toBe(0)
})

test('unknown signing metadata remains unknown rather than unsigned or zero coverage', async ({
  page,
}) => {
  await telemetryFixture(page, 1)
  await page.route(`**/api/v1/environments/${environmentId}/census`, (route) =>
    route.fulfill({
      json: {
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
            zone_count: 1,
            record_count: 0,
            record_model: 'rrsets',
          },
        ],
        zones: {
          complete: true,
          dnssec: { signed: 0, unsigned: 0, unknown: 1 },
          by_provider: [{ key: 'powerdns-authoritative', count: 1 }],
          by_kind: [{ key: 'native', count: 1 }],
        },
        records: {
          complete: true,
          models: ['rrsets'],
          by_type: [],
        },
        audit_activity: [],
        audit_by_resource: [],
      },
    }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}/zones`,
    (route) =>
      route.fulfill({
        json: {
          items: [
            {
              role: 'owner',
              id: 'zone-0.test.',
              name: 'zone-0.test.',
              kind: 'native',
              rrsets: [],
              dnssec: null,
            },
          ],
        },
      }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/zone-0.test.`,
    (route) =>
      route.fulfill({
        json: {
          role: 'owner',
          id: 'zone-0.test.',
          name: 'zone-0.test.',
          kind: 'native',
          rrsets: [],
          dnssec: null,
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
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/zone-0.test./dnssec`,
    (route) =>
      route.fulfill({ status: 422, json: { code: 'dnssec_unsupported' } }),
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
  const entry = page.getByRole('button', {
    name: /zone-0.test.*DNSSEC configuration unknown/,
  })
  await expect(entry).toBeVisible()
  await expect(entry).toContainText('DNSSEC unknown')
  await expect(entry).not.toContainText('Unsigned')
  await expect(
    entry.getByRole('img', {
      name: 'DNSSEC configuration unknown',
      exact: true,
    }),
  ).toBeVisible()
})

test('explicit connection recheck restores failed workbench visibility without waiting for monitoring', async ({
  page,
}) => {
  const requests = await telemetryFixture(page, 1)
  let recovered = false
  const server = () => ({
    role: 'owner',
    id: serverId,
    environment_id: environmentId,
    name: 'Primary DNS',
    provider: 'powerdns-authoritative',
    provider_name: 'PowerDNS Authoritative',
    settings: { base_url: 'https://dns.example.test', server_id: 'localhost' },
    credential_configured: true,
    configured_fields: ['base_url', 'server_id', 'api_key'],
    discovered_version: '5.0.0',
    discovered_daemon_type: 'authoritative',
    last_test_status: recovered ? 'passed' : 'failed',
    last_test_code: recovered ? 'ok' : 'timeout',
    last_tested_at: '2026-01-01T00:00:00Z',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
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
          detail: 'PowerDNS answered.',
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
    requests.filter((path) => /\/servers\/[^/]+\/zones$/.test(path)).length,
  ).toBeGreaterThan(0)
})

test('overview distinguishes pending inventory from an empty or unavailable connection', async ({
  page,
}) => {
  await telemetryFixture(page, 1)
  await page.route(`**/api/v1/environments/${environmentId}/census`, (route) =>
    route.fulfill({
      json: {
        refresh_pending: true,
        collected_at: null,
        servers: [
          {
            id: serverId,
            name: 'Primary',
            provider: 'powerdns-authoritative',
            test_status: 'passed',
            inventory_state: 'pending',
            zones_read: false,
            incomplete: true,
          },
        ],
        zones: {
          complete: false,
          dnssec: { signed: 0, unsigned: 0, unknown: 0 },
          by_provider: [],
          by_kind: [],
        },
        records: { complete: false, models: [], by_type: [] },
        audit_activity: [],
        audit_by_resource: [{ key: 'zones', count: 3 }],
      },
    }),
  )
  await page.goto(`/environments/${environmentId}`)
  await expect(
    page.getByText('Inventory pending', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Zone list unavailable')).toHaveCount(0)
  await expect(page.getByText('No zones configured.')).toHaveCount(0)
  await expect(
    page.getByRole('link', { name: 'Configure server', exact: true }),
  ).toHaveCount(0)
})
