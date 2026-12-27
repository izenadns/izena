import type { ProductFixture } from './application'
import { mockServerProviders } from './server-providers'
import { serverCapabilities } from './dns-capabilities'

export const product: ProductFixture = {
  monoFont: /IBM Plex Mono/,
  environmentLinks: ['Servers', 'DNS'],
  emptyHeading: 'No DNS connections configured',
  parentLabel: 'Server',
  directory: /^\/api\/v1\/environments\/[^/]+\/servers(\/|$)/,
  inventory: {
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
  },
  async mockReads(page) {
    await mockServerProviders(page)
    await page.route(
      /\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/capabilities$/,
      (route) => route.fulfill({ json: serverCapabilities }),
    )

    await page.route(
      (url) => /^\/api\/v1\/environments\/[^/]+\/servers$/.test(url.pathname),
      (route) => {
        if (route.request().method() !== 'GET') return route.fallback()
        return route.fulfill({
          json: { items: [], total: 0, limit: 100, offset: 0 },
        })
      },
    )
  },
}
