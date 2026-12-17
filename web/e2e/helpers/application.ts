import { mockServerProviders } from './server-providers'
import type { Page } from '@playwright/test'
import { serverCapabilities } from './dns-capabilities'
import { mockEnvironmentCatalog } from './environment-catalog'
export const environmentId = '11111111-1111-4111-8111-111111111111'

export const session = {
  user_id: '11111111-1111-4111-8111-111111111111',
  email: 'operator@example.test',
  display_name: 'Operator',
  password_change_required: false,
  identity_provider: 'local',
  enabled_identity_providers: ['local', 'oidc'],
  password_policy: { min_length: 12, max_length: 72 },
  csrf_token: 'csrf-token',
}

export function problem(status: number) {
  return {
    type: 'about:blank',
    title: status === 401 ? 'Unauthorized' : 'Request failed',
    status,
    detail: 'Authentication required',
    code: 'authentication_required',
    request_id: '',
    errors: [],
  }
}

export async function mockPowerDNSReads(page: Page, role = 'owner') {
  const serverId = '77777777-7777-4777-8777-777777777777'
  const prefix = `/api/v1/environments/${environmentId}`
  await page.route(`**${prefix}/census`, (route) =>
    route.fulfill({
      json: {
        refresh_pending: false,
        collected_at: '2026-01-01T00:00:00Z',
        servers: [
          {
            id: serverId,
            name: 'Primary DNS',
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
          dnssec: { signed: 0, unsigned: 1, unknown: 0 },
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
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [
          {
            role,
            id: serverId,
            environment_id: environmentId,
            name: 'Primary DNS',
            provider: 'powerdns-authoritative',
            provider_name: 'PowerDNS Authoritative',
            settings: {
              base_url: 'https://dns.example.test',
              server_id: 'localhost',
            },
            credential_configured: true,
            configured_fields: ['base_url', 'server_id', 'api_key'],
            last_test_status: 'passed',
            last_test_code: 'ok',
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
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({
      json: {
        items: [
          {
            role,
            id: 'example.test.',
            name: 'example.test.',
            kind: 'native',
            serial: 12,
            rrsets: [],
          },
        ],
      },
    }),
  )
  await page.route(`**${prefix}/servers/${serverId}/zones/*/dnssec`, (route) =>
    route.fulfill({
      json: { enabled: false, active: false, keys: [] },
    }),
  )
  await page.route(`**${prefix}/servers/*/audit-events?*`, (route) =>
    route.fulfill({ json: { items: [], next_cursor: null } }),
  )
}
export async function mockSystemCapabilities(
  page: Page,
  isSystemAdmin = false,
) {
  await page.route('**/api/v1/system/capabilities', (route) =>
    route.fulfill({ json: { is_system_admin: isSystemAdmin } }),
  )
}

export async function mockApplicationReads(page: Page, isSystemAdmin = false) {
  // Mocked tests must never contact a developer's live API. In particular,
  // an unrelated real 401 would clear the mocked session's CSRF state.
  // Scenario-specific handlers registered later take precedence.
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockServerProviders(page)
  await mockSystemCapabilities(page, isSystemAdmin)
  await page.route(
    /\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/capabilities$/,
    (route) => route.fulfill({ json: serverCapabilities }),
  )
  await mockEnvironmentCatalog(page, [])
  await page.route('**/api/v1/**/audit-filter-choices?*', (route) =>
    route.fulfill({ json: { items: [], next_cursor: null } }),
  )
  // The shell and overview compose live resource queries even when a test is
  // exercising an unrelated workflow. Keep those reads deterministic;
  // individual tests register more specific handlers for their scenario.
  await page.route(
    (url) => {
      const pathname = new URL(url).pathname
      return /^\/api\/v1\/environments\/[^/]+\/(census|servers|audit-events|servers\/[^/]+\/audit-events)$/.test(
        pathname,
      )
    },
    (route) => {
      if (route.request().method() !== 'GET') return route.fallback()
      const pathname = new URL(route.request().url()).pathname
      if (pathname.endsWith('/census'))
        return route.fulfill({
          json: {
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
      if (pathname.endsWith('/audit-events'))
        return route.fulfill({ json: { items: [], next_cursor: null } })
      return route.fulfill({
        json: { items: [], total: 0, limit: 100, offset: 0 },
      })
    },
  )
}
