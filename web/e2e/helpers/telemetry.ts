import type { AuditEvent } from '../../src/lib/api/openapi.gen'
import {
  mockApplicationReads,
  environmentId,
  environmentList,
} from './application'
import { mockEnvironmentCatalog } from './environment-catalog'
import { expect, type Page } from '@playwright/test'
export async function telemetryFixture(page: Page, total = 1) {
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

export async function mockTimestamp(
  page: Page,
  resource: Pick<
    AuditEvent,
    'action' | 'resource_type' | 'resource_name' | 'parent' | 'item_id'
  >,
) {
  await page.route('**/audit-events?*', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: '33333333-3333-4333-8333-333333333333',
            environment_id: environmentId,
            actor_kind: 'system',
            ...resource,
            status: 'succeeded',
            created_at: '2026-01-01T23:30:00Z',
            details: {},
          },
        ],
        next_cursor: null,
      },
    }),
  )
}
