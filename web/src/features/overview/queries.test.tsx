// @vitest-environment jsdom

import { clearProtectedQueryData } from '@/features/auth/queries'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, expect, it, vi } from 'vite-plus/test'
import { useEnvironmentCensus } from './queries'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

const environmentId = '11111111-1111-4111-8111-111111111111'

it('polls for at most a minute per pending interval, resetting after completion or logout', async () => {
  vi.useFakeTimers()
  let pending = false
  let collectedAt: string | null = null
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async () =>
      Response.json({ refresh_pending: pending, collected_at: collectedAt }),
    )
  const client = new QueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const mount = () =>
    renderHook(() => useEnvironmentCensus(environmentId), { wrapper })
  const advance = async (ms: number, requests: number) => {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ms)
    })
    expect(fetch).toHaveBeenCalledTimes(requests)
    fetch.mockClear()
  }

  const first = mount()
  await advance(0, 1)
  pending = true
  await advance(60_000, 1) // First observation starts the fast interval.
  await advance(60_000, 12)
  await advance(59_999, 0)
  pending = false
  collectedAt = '2026-12-01T10:00:00Z'
  await advance(1, 1)

  // The oldest contributing read can stay unchanged through another refresh.
  pending = true
  await advance(60_000, 1)
  await advance(60_000, 12)
  await advance(5_000, 0)

  first.unmount()
  await clearProtectedQueryData(client)
  mount()
  await advance(0, 1)
  await advance(5_000, 1)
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
    await vi.advanceTimersByTimeAsync(70_000)
  })
  expect(fetch).toHaveBeenCalledTimes(2)
})
