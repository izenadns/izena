// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, expect, it, vi } from 'vite-plus/test'

import {
  useCreateGlobalServiceAccountToken,
  useIssuePersonalToken,
} from './queries'

afterEach(() => {
  clearCsrfToken()
  cleanup()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

it('releases personal and service-account token results when their owners unmount before issuance', async () => {
  setCsrfToken('test-csrf-token')
  vi.useFakeTimers()
  const pending = Promise.withResolvers<void>()
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
    await pending.promise
    return Response.json(
      {
        id: 'token-id',
        name: 'automation',
        token: 'request-only-placeholder',
      },
      { status: 201 },
    )
  })
  const client = new QueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const { result, unmount } = renderHook(
    () => ({
      service: useCreateGlobalServiceAccountToken('account-id'),
      personal: useIssuePersonalToken('user-id'),
    }),
    { wrapper },
  )
  let issued!: Promise<unknown>
  act(() => {
    issued = Promise.all([
      result.current.service.mutateAsync({
        serviceAccountId: 'account-id',
        data: { name: 'automation' },
      }),
      result.current.personal.mutateAsync({
        data: { name: 'personal', grants: [] },
      }),
    ])
  })
  unmount()
  await act(async () => {
    pending.resolve()
    await issued
    await vi.advanceTimersByTimeAsync(0)
  })
  expect(client.getMutationCache().getAll()).toHaveLength(0)
  expect(client.getQueryCache().getAll()).toHaveLength(0)
  client.clear()
})
