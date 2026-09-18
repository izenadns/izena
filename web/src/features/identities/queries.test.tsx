// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vite-plus/test'

import { useCreateGlobalServiceAccountToken } from './queries'

afterEach(() => {
  clearCsrfToken()

  cleanup()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

it('does not retain a one-time result in mutation history after its owner unmounts', async () => {
  vi.useFakeTimers()
  let release!: () => void
  const pending = new Promise<void>((resolve) => {
    release = resolve
  })
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
    await pending
    return Response.json(
      {
        id: 'token-id',
        name: 'automation',
        token: 'request-only-placeholder',
      },
      { status: 201 },
    ) as never
  })
  const client = new QueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const { result, unmount } = renderHook(
    () => useCreateGlobalServiceAccountToken('account-id'),
    {
      wrapper,
    },
  )
  let issued!: ReturnType<typeof result.current.mutateAsync>
  act(() => {
    issued = result.current.mutateAsync({
      serviceAccountId: 'account-id',
      data: { name: 'automation' },
    })
  })
  unmount()
  await act(async () => {
    release()
    await issued
    await vi.advanceTimersByTimeAsync(0)
  })
  expect(client.getMutationCache().getAll()).toHaveLength(0)
  expect(client.getQueryCache().getAll()).toHaveLength(0)
  client.clear()
})

beforeEach(() => setCsrfToken('test-csrf-token'))
