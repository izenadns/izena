import { expect, test } from '@playwright/test'
import { environmentId, mockApplicationReads } from './helpers/application'
import { directoryPage, zoneDirectory } from './helpers/dns'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { switchToBeta } from './helpers/navigation'
test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))
test('switches environment context from an opaque zone deep link and remembers the destination', async ({
  page,
}) => {
  const secondEnvironmentId = '22222222-2222-4222-8222-222222222222'
  const serverId = '33333333-3333-4333-8333-333333333333'
  const primaryServer = {
    role: 'viewer' as const,
    id: serverId,
    environment_id: environmentId,
    name: 'Primary DNS',
    provider: 'fixture-dns',
    provider_name: 'Fixture DNS',
    settings: {
      base_url: 'https://dns.example.test',
      server_id: 'localhost',
    },
    credential_configured: true,
    configured_fields: ['base_url', 'server_id', 'api_key'],
    last_test_status: 'passed' as const,
    last_test_code: 'ok',
    last_tested_at: '2026-01-01T00:00:00Z',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  await page.route(
    (url) => url.pathname === `/api/v1/environments/${environmentId}/servers`,
    (route) =>
      route.fulfill({
        json: {
          items: [primaryServer],
          total: 1,
          limit: 100,
          offset: 0,
        },
      }),
  )
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'viewer' },
    { id: secondEnvironmentId, name: 'Beta', role: 'viewer' },
  ])
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${serverId}`,
    (route) => route.fulfill({ json: primaryServer }),
  )
  const zone = {
    role: 'viewer',
    id: 'opaque/zone.',
    name: 'opaque/zone.',
    kind: 'native',
    serial: 1,
    rrsets: [],
  }
  await page.route(zoneDirectory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [zone]) }),
  )
  await page.route(
    (url) =>
      url.pathname ===
      `/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent(zone.id)}`,
    (route) =>
      route.fulfill({ json: { ...zone, zone_context: 'A'.repeat(43) } }),
  )
  await page.goto(
    `/environments/${environmentId}/zones?server=${encodeURIComponent(serverId)}&zone=${encodeURIComponent('opaque/zone.')}`,
  )
  await expect(
    page.getByRole('heading', { name: 'opaque/zone.' }),
  ).toBeVisible()
  await expect(page).toHaveTitle('DNS – Izena')
  await switchToBeta(page, secondEnvironmentId)
})
