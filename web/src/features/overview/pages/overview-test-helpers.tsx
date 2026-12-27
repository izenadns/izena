import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, expect, vi } from 'vite-plus/test'

import type { EnvironmentSummary } from '@/features/environments/context'
import type { EnvironmentCensus } from '@/features/overview/api'
import { queryKeys } from '@/lib/query/query-keys'
import { OverviewPage } from '@/features/overview/pages/overview-page'

vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => (
    <a href={to}>{children}</a>
  ),
}))

export const environment = {
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Production',
  role: 'owner' as const,
}

export const pinnedNow = new Date('2026-12-07T19:05:00Z')

export const recentEvent = {
  id: 'event',
  action: 'access.grant.create',
  resource_name: 'Operators',
  created_at: '2026-12-07T19:00:00Z',
  status: 'succeeded',
}
export const recentActivity = { items: [recentEvent], next_cursor: null }

export function mockOverview(
  census: EnvironmentCensus | (() => Response),
  target: EnvironmentSummary = environment,
  activity = () => Response.json({ items: [], next_cursor: null }),
) {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const { pathname } = new URL(
      input instanceof Request ? input.url : input,
      'https://app.test',
    )
    switch (pathname) {
      case '/api/v1/environments':
        return Response.json({
          items: [target],
          total: 1,
          limit: 100,
          offset: 0,
        })
      case '/api/v1/session':
        return Response.json({ password_change_required: false })
      case `/api/v1/environments/${environment.id}/census`:
        return typeof census === 'function' ? census() : Response.json(census)
      case `/api/v1/environments/${environment.id}/audit-events`:
        return activity()
      default:
        throw new Error(`Unexpected GET ${pathname}`)
    }
  })
}

export function renderRefreshableOverview(snapshot: EnvironmentCensus) {
  let failed = false
  mockOverview(() =>
    failed
      ? Response.json({ code: 'unavailable' }, { status: 503 })
      : Response.json(snapshot),
  )
  const { queryClient } = renderApp()
  return async function failRefresh() {
    failed = true
    await queryClient.refetchQueries({
      queryKey: queryKeys.environments.census(environment.id),
    })
    expect(await screen.findByText(/Metrics refresh failed/)).toBeVisible()
  }
}

export function panel(name: string) {
  return within(screen.getByRole('heading', { name }).closest('section')!)
}
export function renderApp(
  queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  }),
) {
  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <OverviewPage environmentId={environment.id} />
      </QueryClientProvider>,
    ),
  }
}

beforeEach(() => {
  vi.spyOn(Date, 'now').mockReturnValue(pinnedNow.getTime())
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})
