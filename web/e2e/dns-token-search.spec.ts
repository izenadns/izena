import { randomUUID } from 'node:crypto'
import { test, expect, type Page } from '@playwright/test'
import {
  mockTokenScopeNames,
  expectSecondPageDuringSearch,
  expectSearchPageCorrection,
  unavailableTokenRow,
} from './helpers/token-search'

async function mockDNSNames(
  page: Page,
  scope: 'server' | 'zone',
  distinctZones = false,
) {
  const serverId = randomUUID()
  const zoneId = 'opaque-zone-id'
  const names = { server: 'Primary DNS', zone: 'review.example.' }
  const fixture = await mockTokenScopeNames(page, (index) => ({
    parent: { kind: 'dns.server', id: serverId },
    ...(scope === 'zone'
      ? { item_id: distinctZones ? `${zoneId}-${index + 1}` : zoneId }
      : {}),
  }))
  const { environmentId, gate, state } = fixture
  const dns = { unavailable: false, zoneReads: [] as string[] }
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/**`,
    async (route) => {
      const path = new URL(route.request().url()).pathname
      const zonePath = `/api/v1/environments/${environmentId}/servers/${serverId}/zones/`
      const zoneTarget =
        path.startsWith(zonePath) && path.endsWith('/metadata')
          ? decodeURIComponent(path.slice(zonePath.length, -'/metadata'.length))
          : undefined
      const dimension = zoneTarget ? 'zone' : 'server'
      if (zoneTarget) dns.zoneReads.push(zoneTarget)
      if (dimension === scope) {
        state.waiting = true
        await gate
      }
      if (dns.unavailable)
        return route.fulfill({
          status: 404,
          json: {
            status: 404,
            title: 'Not found',
            detail: 'Resource unavailable',
            errors: [],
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
    },
  )

  return { ...fixture, dns, name: names[scope] }
}

for (const scope of ['server', 'zone'] as const) {
  test(`personal-token search preserves page two while ${scope} names load`, async ({
    page,
  }) => {
    await page.clock.install()
    await expectSecondPageDuringSearch(page, await mockDNSNames(page, scope))
  })
}
test('reads zone metadata for only the visible unfiltered token page', async ({
  page,
}) => {
  const fixture = await mockDNSNames(page, 'zone', true)
  await page.goto('/tokens?page=2&pageSize=10')
  try {
    await expect(
      page.getByText('Showing 11–13 of 13', { exact: true }),
    ).toBeVisible()
    await expect
      .poll(() => fixture.dns.zoneReads.toSorted())
      .toEqual(['opaque-zone-id-11', 'opaque-zone-id-12', 'opaque-zone-id-13'])
  } finally {
    fixture.release()
  }
})

test('personal-token search resolves unavailable server and zone names', async ({
  page,
}) => {
  const fixture = await mockDNSNames(page, 'zone')
  fixture.dns.unavailable = true
  const row = await unavailableTokenRow(page, fixture)
  await expect(row).toContainText('Unavailable server')
  await expect(row).toContainText('Unavailable zone')
})

test('corrects the page after resolving server names', async ({ page }) => {
  await page.clock.install()
  await expectSearchPageCorrection(page, await mockDNSNames(page, 'server'))
})
