// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vite-plus/test'

import { queryKeys } from '@/lib/query/query-keys'
import { useChangePassword } from './use-change-password'

const navigate = vi.hoisted(() => vi.fn(async () => {}))
vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => navigate,
}))

afterEach(() => {
  clearCsrfToken()

  cleanup()
  navigate.mockClear()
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

it.each([true, false])(
  'after a rejected password change only follows a resolved gate (required=%s)',
  async (required) => {
    const client = new QueryClient()
    client.setQueryData(queryKeys.auth.session, {
      password_change_required: required,
    })
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(null, { status: 403 }))
      .mockResolvedValueOnce(Response.json({ password_change_required: false }))
    const { result } = renderHook(() => useChangePassword('/identities'), {
      wrapper,
    })
    await act(async () => {
      await expect(
        result.current.mutateAsync('request-only-placeholder'),
      ).rejects.toMatchObject({ status: 403 })
    })
    if (required)
      expect(navigate).toHaveBeenCalledWith({
        href: '/identities',
        replace: true,
      })
    else expect(navigate).not.toHaveBeenCalled()
    client.clear()
  },
)
