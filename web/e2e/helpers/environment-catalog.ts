import type { Page } from '@playwright/test'

type CatalogEnvironment = {
  id: string
  name: string
  role?: string
}

export async function mockEnvironmentCatalog(
  page: Page,
  environments: readonly CatalogEnvironment[],
) {
  await page.route(
    (url) => url.pathname === '/api/v1/environments',
    (route) => {
      if (route.request().method() !== 'GET') return route.fallback()

      const params = new URL(route.request().url()).searchParams
      const limit = Number(params.get('limit') ?? 100)
      const offset = Number(params.get('offset') ?? 0)
      const search = (params.get('search') ?? '').toLowerCase()
      const matching = environments.filter((environment) =>
        environment.name.toLowerCase().includes(search),
      )
      return route.fulfill({
        json: {
          items: matching.slice(offset, offset + limit).map((environment) => ({
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
            ...environment,
          })),
          total: matching.length,
          limit,
          offset,
        },
      })
    },
  )
}
