import type { Page } from '@playwright/test'
import type { EnvironmentCensus, Zone } from '../../src/lib/api/openapi.gen'
import { emptyCensus, environmentId } from './application'
import { zoneCapabilities } from './dns-capabilities'

export function zoneDirectory(url: URL) {
  return url.pathname === `/api/v1/environments/${environmentId}/zones`
}

type DirectoryZone = Pick<
  Zone,
  | 'id'
  | 'name'
  | 'kind'
  | 'serial'
  | 'dnssec'
  | 'dnssec_deferred'
  | 'dnssec_unavailable'
  | 'observed_counts'
>

// The directory cannot supply an exact role, edit conditions or records.
export function directoryCopy(serverId: string, zone: DirectoryZone) {
  return {
    server_id: serverId,
    zone: {
      id: zone.id,
      name: zone.name,
      kind: zone.kind,
      serial: zone.serial,
      dnssec: zone.dnssec,
      dnssec_deferred: zone.dnssec_deferred,
      dnssec_unavailable: zone.dnssec_unavailable,
      observed_counts: zone.observed_counts,
      rrsets: [],
    },
  }
}

export function directoryPage(serverId: string, zones: DirectoryZone[]) {
  return {
    revision: 'directory',
    complete: true,
    refresh_pending: false,
    refresh_failed: false,
    kinds: [...new Set(zones.map((zone) => zone.kind))],
    items: zones.map((zone) => ({
      unresolved: false,
      copies: [directoryCopy(serverId, zone)],
    })),
  }
}

export const primaryServer = {
  role: 'owner',
  id: '77777777-7777-4777-8777-777777777777',
  environment_id: environmentId,
  name: 'Primary DNS',
  provider: 'fixture-dns',
  provider_name: 'Fixture DNS',
  settings: { base_url: 'https://dns.example.test', server_id: 'localhost' },
  credential_configured: true,
  configured_fields: ['base_url', 'server_id', 'api_key'],
  last_test_status: 'passed',
  last_test_code: 'ok',
  last_tested_at: '2026-01-01T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

export const nativeZone = {
  role: 'owner',
  id: 'example.test.',
  name: 'example.test.',
  kind: 'native',
  serial: 12,
  zone_context: 'A'.repeat(43),
  capabilities: zoneCapabilities('native'),
}

export function serverCensus(
  server: typeof primaryServer,
  dnssec: { signed: number; unsigned: number; unknown: number },
  types: { type: string; count: number }[] = [],
) {
  const count = dnssec.signed + dnssec.unsigned + dnssec.unknown
  return {
    ...emptyCensus,
    inventory: {
      ...emptyCensus.inventory,
      servers: [
        {
          id: server.id,
          name: server.name,
          provider: server.provider,
          provider_name: server.provider_name,
          test_status: 'passed',
          test_code: 'ok',
          zones_read: true,
          incomplete: false,
          zone_count: count,
          record_count: types.reduce((sum, item) => sum + item.count, 0),
          record_model: 'rrsets',
        },
      ],
      zones: {
        complete: true,
        dnssec,
        by_provider: count ? [{ key: server.provider, count }] : [],
        by_kind: count ? [{ key: 'native', count }] : [],
      },
      records: { complete: true, models: ['rrsets'], by_type: types },
    },
  } satisfies EnvironmentCensus
}

export async function mockDNSReads(page: Page, role = 'owner') {
  const serverId = primaryServer.id
  const prefix = `/api/v1/environments/${environmentId}`
  await page.route(`**${prefix}/census`, (route) =>
    route.fulfill({
      json: serverCensus(primaryServer, { signed: 0, unsigned: 1, unknown: 0 }),
    }),
  )
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [
          {
            ...primaryServer,
            role,
            can_remove: role === 'owner' || role === 'admin',
          },
        ],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  const zone = { ...nativeZone, role, rrsets: [] }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [zone] } }),
  )
  await page.route(zoneDirectory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [zone]) }),
  )
  await page.route(`**${prefix}/zones/refresh`, (route) =>
    route.fulfill({ status: 202 }),
  )
  await page.route(
    `**${prefix}/servers/${serverId}/zones/${zone.id}`,
    (route) => route.fulfill({ json: zone }),
  )
}
