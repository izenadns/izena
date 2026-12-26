// @vitest-environment jsdom

import { useEnvironmentAudit } from '@/features/audit/queries'
import { createAppQueryClient } from '@/lib/query/query-client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vite-plus/test'
import { useEnvironmentCensus } from './queries'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

const environmentId = '11111111-1111-4111-8111-111111111111'

it('isolates a zone activity denial and a different environment denial from the current overview', async () => {
  const client = createAppQueryClient()
  let status = 200
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    Response.json({ refresh_pending: false, items: [] }, { status }),
  )
  const { result } = renderHook(
    () => ({
      census: useEnvironmentCensus(environmentId),
      zone: useEnvironmentAudit(environmentId, {
        serverId: 'server',
        zoneId: 'zone',
      }),
      other: useEnvironmentAudit('other'),
    }),
    {
      wrapper: ({ children }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      ),
    },
  )
  await waitFor(() =>
    expect(
      Object.values(result.current).every((query) => query.isSuccess),
    ).toBe(true),
  )
  status = 403
  for (const key of ['zone', 'other'] as const) {
    await result.current[key].refetch()
    await waitFor(() => expect(result.current[key].data).toBeUndefined())
    expect(result.current.census.data).toBeDefined()
  }
})

it.each([401, 403, 404])('stops polling after HTTP %i', async (status) => {
  vi.useFakeTimers()
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ refresh_pending: true }))
    .mockResolvedValueOnce(Response.json({}, { status }))
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  renderHook(() => useEnvironmentCensus(environmentId), {
    wrapper: ({ children }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    ),
  })
  await act(async () => {
    await vi.advanceTimersByTimeAsync(59_999)
    expect(fetch).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(120_000)
  })
  expect(fetch).toHaveBeenCalledTimes(2)
})
