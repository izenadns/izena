// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { ApiError } from '@/lib/api/errors'
import { useSessionLifecycle } from './use-session-lifecycle'

const { navigate, router, useAuthSession, useLogout } = vi.hoisted(() => ({
  navigate: vi.fn(async () => {}),
  router: { state: { location: { href: '' } } },
  useAuthSession: vi.fn(),
  useLogout: vi.fn(),
}))
vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => navigate,
  useRouter: () => router,
  useRouterState: ({
    select,
  }: {
    select: (state: typeof router.state) => string
  }) => select(router.state),
}))
vi.mock('./use-logout', () => ({ useLogout }))
vi.mock('@/features/auth/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/auth/queries')>()),
  useAuthSession,
}))

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('session transition ownership', () => {
  it.each([
    ['/tokens', '/tokens'],
    ['/session/ended?reason=signed_out&redirect=%2F', '/'],
  ])(
    'holds polling and preserves the expiry destination from %s during logout',
    async (href, redirect) => {
      router.state.location.href = href
      useAuthSession.mockReturnValue({
        isError: true,
        isSuccess: false,
        error: new ApiError(401, null),
      })
      const client = new QueryClient()
      const wrapper = ({ children }: { children: ReactNode }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      )
      const { rerender } = renderHook(
        ({ held }) => {
          useLogout.mockReturnValue({ isPending: held })
          return useSessionLifecycle('protected')
        },
        { initialProps: { held: true }, wrapper },
      )
      expect(useAuthSession).toHaveBeenLastCalledWith({ poll: false })
      expect(navigate).not.toHaveBeenCalled()
      rerender({ held: false })
      await waitFor(() =>
        expect(navigate).toHaveBeenCalledWith(
          expect.objectContaining({
            to: '/session/ended',
            search: { reason: 'expired', redirect },
          }),
        ),
      )
      router.state.location.href = '/session/ended?reason=expired'
      rerender({ held: false })
      expect(navigate).toHaveBeenCalledTimes(1)
    },
  )
})
