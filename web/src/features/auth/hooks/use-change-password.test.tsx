// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vite-plus/test'

import { useChangePassword } from './use-change-password'

vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => vi.fn(async () => {}),
}))

afterEach(() => {
  clearCsrfToken()

  cleanup()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

it('discards the submitted password when the password page unmounts', async () => {
  vi.useFakeTimers()
  vi.spyOn(globalThis, 'fetch').mockImplementation(
    async () => new Response(null, { status: 204 }),
  )
  const client = new QueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const { result, unmount } = renderHook(() => useChangePassword('/'), {
    wrapper,
  })
  await act(async () => {
    await result.current.mutateAsync('request-only-placeholder')
  })
  expect(client.getMutationCache().getAll()).toHaveLength(1)
  unmount()
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0)
  })
  expect(client.getMutationCache().getAll()).toHaveLength(0)
  client.clear()
})

beforeEach(() => setCsrfToken('test-csrf-token'))
