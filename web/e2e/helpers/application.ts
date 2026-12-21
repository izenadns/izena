import { randomUUID } from 'node:crypto'
import { mockServerProviders } from './server-providers'
import type { Problem, Session } from '../../src/lib/api/openapi.gen'
import type { Page } from '@playwright/test'
import { serverCapabilities } from './dns-capabilities'
import { mockEnvironmentCatalog } from './environment-catalog'
export const environmentId = '11111111-1111-4111-8111-111111111111'

export function environmentList(count: number) {
  return Array.from({ length: count }, (_, index) => ({
    id:
      index === 0
        ? environmentId
        : `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
    name: `Environment ${index + 1}`,
    role: 'owner',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }))
}

export const applicationName = 'Izena'
export const emptyOverviewHeading = 'No environments configured'

const lifetime = {
  idle_expires_at: '2099-01-01T10:00:00Z',
  absolute_expires_at: '2099-01-01T18:00:00Z',
}

export const session: Session = {
  ...lifetime,
  user_id: '11111111-1111-4111-8111-111111111111',
  email: 'operator@example.test',
  display_name: 'Operator',
  password_change_required: false,
  identity_provider: 'local',
  enabled_identity_providers: ['local', 'oidc'],
  password_policy: { min_length: 12, max_length: 72 },
  csrf_token: 'csrf-token',
}

const failures: Record<number, [string, string]> = {
  401: ['authentication_required', 'Authentication required'],
  403: ['forbidden', 'Forbidden'],
  404: ['not_found', 'Not found'],
  409: ['conflict', 'Conflict'],
  503: [
    'dependency_unavailable',
    'A required service is temporarily unavailable',
  ],
}

export function problem(status: number, detail?: string): Problem {
  const [code, message] = failures[status] ?? [
    'request_failed',
    'Request failed',
  ]
  return {
    type: 'about:blank',
    title: detail ?? message,
    status,
    detail: detail ?? message,
    code,
    request_id: randomUUID(),
    errors: [],
  }
}

export const emptyCensus = {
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
}

export async function mockDNSReads(page: Page, role = 'owner') {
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
            provider: 'fixture-dns',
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
          by_provider: [{ key: 'fixture-dns', count: 1 }],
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
  await page.route('**/api/v1/session/activity', (route) =>
    route.fulfill({ json: lifetime }),
  )
  await page.route(
    (url) => url.pathname.startsWith('/auth/'),
    (route) => route.abort('blockedbyclient'),
  )
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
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
        return route.fulfill({ json: emptyCensus })
      if (pathname.endsWith('/audit-events'))
        return route.fulfill({ json: { items: [], next_cursor: null } })
      return route.fulfill({
        json: { items: [], total: 0, limit: 100, offset: 0 },
      })
    },
  )
}

export async function mockEmptyDirectory(page: Page) {
  for (const resource of ['users', 'groups', 'service-accounts']) {
    await page.route(`**/api/v1/${resource}?*`, (route) =>
      route.fulfill({
        json: { items: [], total: 0, limit: 100, offset: 0 },
      }),
    )
  }
  await page.route('**/api/v1/system/administrators', (route) =>
    route.fulfill({ json: [] }),
  )
}
