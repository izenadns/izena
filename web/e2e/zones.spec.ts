import { zoneCapabilities } from './helpers/dns-capabilities'
import { expect, test } from '@playwright/test'
import {
  environmentId,
  mockApplicationReads,
  mockDNSReads,
  session,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { openZoneActions } from './helpers/zone-actions'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test.describe('Zone administration', () => {
  test.beforeEach(async ({ page }) => mockDNSReads(page))
  test('replaces and deletes complete rrsets without record-level writes', async ({
    page,
  }) => {
    const serverId = '77777777-7777-4777-8777-777777777777'
    const zoneId = 'example.test.'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'owner',
    }
    let rrsetDeleted = false
    let zone = {
      role: 'owner',
      id: zoneId,
      name: 'example.test.',
      kind: 'native',
      capabilities: zoneCapabilities('native'),
      serial: 12,
      zone_context: 'A'.repeat(43),
      rrsets: [
        {
          resource_version: 'B'.repeat(43),
          name: 'www.example.test.',
          type: 'A',
          ttl: 300,
          records: [
            { content: '192.0.2.10', disabled: false },
            { content: '192.0.2.11', disabled: false },
          ],
          comments: [],
        },
      ],
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: { ...session, csrf_token: 'csrf' },
      }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      (route) =>
        route.fulfill({
          json: {
            role: 'owner',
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
            last_test_status: 'passed',
            last_test_code: 'ok',
            last_tested_at: '2026-01-01T00:00:00Z',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones`,
      (route) => route.fulfill({ json: { items: [zone] } }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent(zoneId)}`,
      (route) => route.fulfill({ json: zone }),
    )
    await page.route(
      (url) =>
        new URL(url).pathname ===
        `/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent(zoneId)}/rrsets`,
      async (route) => {
        if (route.request().method() === 'PATCH') {
          expect(route.request().headers()['izena-expected-version']).toBe(
            'B'.repeat(43),
          )
          expect(route.request().postDataJSON()).toEqual({
            base: zone.rrsets[0],
            changes: [{ original: zone.rrsets[0]!.records[1] }],
          })
          const replaced = {
            ...zone.rrsets[0]!,
            resource_version: 'C'.repeat(43),
            records: [{ content: '192.0.2.10', disabled: false }],
          }
          zone = { ...zone, rrsets: [replaced] }
          return route.fulfill({ json: replaced })
        }
        expect(route.request().method()).toBe('DELETE')
        expect(route.request().headers()['izena-expected-version']).toBe(
          'C'.repeat(43),
        )
        rrsetDeleted = true
        zone = { ...zone, rrsets: [] }
        return route.fulfill({ status: 204 })
      },
    )

    await page.goto(
      `/environments/${environmentId}/zones?server=${encodeURIComponent(serverId)}&zone=${encodeURIComponent(zoneId)}`,
    )
    await page.getByRole('button', { name: 'Edit', exact: true }).click()
    await page.getByRole('button', { name: 'remove' }).last().click()
    await page.getByLabel('IPv4 address').first().fill('192.0.2.10')
    await page.getByRole('button', { name: 'Replace RRset' }).click()
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(
      page.getByRole('cell', { name: '192.0.2.10', exact: true }),
    ).toBeVisible()
    await expect(page.getByText('192.0.2.11', { exact: true })).toHaveCount(0)
    await page.getByRole('button', { name: 'Del', exact: true }).click()
    await page.getByRole('button', { name: 'Delete RRset' }).last().click()
    await expect.poll(() => rrsetDeleted).toBe(true)
    await expect(
      page.getByText('The provider reports no RRsets in this zone.'),
    ).toBeVisible()
  })

  test('preserves disabled record state when an rrset is saved unchanged', async ({
    page,
  }) => {
    const serverId = '77777777-7777-4777-8777-777777777777'
    const zoneId = 'example.test.'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'owner',
    }
    let submitted: {
      records: { content: string; options?: unknown }[]
    } | null = null
    const zone = {
      role: 'owner',
      id: zoneId,
      name: zoneId,
      kind: 'native',
      capabilities: zoneCapabilities('native'),
      serial: 12,
      zone_context: 'A'.repeat(43),
      rrsets: [
        {
          resource_version: 'B'.repeat(43),
          name: 'www.example.test.',
          type: 'A',
          ttl: 300,
          records: [
            { content: '192.0.2.10', disabled: false },
            {
              content: '192.0.2.11',
              disabled: true,
              options: { disabled: { boolean: true } },
            },
          ],
          comments: [],
        },
      ],
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ json: { ...session } }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      (route) =>
        route.fulfill({
          json: {
            role: 'owner',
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
            last_test_status: 'passed',
            last_test_code: 'ok',
            last_tested_at: '2026-01-01T00:00:00Z',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones`,
      (route) => route.fulfill({ json: { items: [zone] } }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent(zoneId)}`,
      (route) => route.fulfill({ json: zone }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent(zoneId)}/rrsets**`,
      (route) => {
        submitted = route.request().postDataJSON() as typeof submitted
        return route.fulfill({ json: zone.rrsets[0] })
      },
    )

    await page.goto(
      `/environments/${environmentId}/zones?server=${encodeURIComponent(serverId)}&zone=${encodeURIComponent(zoneId)}`,
    )
    await page.getByRole('button', { name: 'Edit', exact: true }).click()
    await expect(page.getByRole('checkbox', { name: 'Disabled' })).toBeChecked()
    const replaceButton = page.getByRole('button', { name: 'Replace RRset' })
    await replaceButton.click()

    await expect
      .poll(() => submitted?.records)
      .toEqual([
        { content: '192.0.2.10' },
        { content: '192.0.2.11', options: { disabled: { boolean: true } } },
      ])
  })

  test('shows out-of-band zone changes after refresh and removes the deleted zone', async ({
    page,
  }) => {
    const serverId = '77777777-7777-4777-8777-777777777777'
    const zoneId = 'example.test.'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'owner',
    }
    let zoneExists = true
    let deleteObserved = false
    const initialZone = {
      role: 'owner',
      id: zoneId,
      name: zoneId,
      kind: 'native' as const,
      capabilities: zoneCapabilities('native'),
      serial: 12,
      rrsets: [
        {
          name: 'www.example.test.',
          type: 'A',
          ttl: 300,
          records: [{ content: '192.0.2.10', disabled: false }],
          comments: [],
        },
      ],
    }
    let currentZone = initialZone
    const initialRRset = initialZone.rrsets[0]
    if (!initialRRset)
      throw new Error('zone fixture requires its initial rrset')

    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ json: { ...session } }),
    )
    await page.route(
      (url) =>
        new URL(url).pathname ===
        `/api/v1/environments/${environmentId}/servers`,
      (route) =>
        route.fulfill({
          json: {
            items: [
              {
                role: 'owner',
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
                last_test_status: 'passed',
                last_test_code: 'ok',
                last_tested_at: '2026-01-01T00:00:00Z',
                created_at: '2026-01-01T00:00:00Z',
                updated_at: '2026-01-01T00:00:00Z',
              },
            ],
            total: 1,
            limit: 100,
            offset: 0,
          },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      (route) =>
        route.fulfill({
          json: {
            role: 'owner',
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
            last_test_status: 'passed',
            last_test_code: 'ok',
            last_tested_at: '2026-01-01T00:00:00Z',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones`,
      (route) =>
        route.fulfill({ json: { items: zoneExists ? [currentZone] : [] } }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent(zoneId)}`,
      (route) => {
        if (route.request().method() === 'DELETE') {
          deleteObserved = true
          zoneExists = false
          return route.fulfill({ status: 204 })
        }
        return route.fulfill({ json: currentZone })
      },
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones/${encodeURIComponent(zoneId)}/dnssec`,
      (route) => route.fulfill({ json: { enabled: false, active: false } }),
    )

    await page.goto(
      `/environments/${environmentId}/zones?server=${encodeURIComponent(serverId)}&zone=${encodeURIComponent(zoneId)}`,
    )
    await expect(page.getByText('12', { exact: true }).first()).toBeVisible()
    currentZone = {
      ...currentZone,
      serial: 13,
      rrsets: [
        {
          ...initialRRset,
          records: [{ content: '192.0.2.20', disabled: false }],
        },
      ],
    }
    const actions = await openZoneActions(page)
    await actions
      .getByRole('button', { name: 'Refresh zone', exact: true })
      .click()
    await expect(page.getByText('13', { exact: true }).first()).toBeVisible()
    await expect(page.getByText('192.0.2.20')).toBeVisible()

    await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
    await expect(
      page.getByRole('dialog').getByText(/no local rollback/i),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Delete zone' }).click()
    await expect.poll(() => deleteObserved).toBe(true)
    await expect(
      page.getByRole('heading', { name: 'This environment has no zones yet' }),
    ).toBeVisible()
  })
})
