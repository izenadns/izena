import { QueryClient } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { ApiError } from '@/lib/api/errors'
import * as auth from '@/features/auth/api'
import {
  requireAuthenticatedRoute,
  requirePasswordChangeRoute,
} from '@/features/auth/guards'
import { sessionQueryOptions } from '@/features/auth/queries'

const session: auth.Session = {
  user_id: '11111111-1111-4111-8111-111111111111',
  email: 'operator@example.test',
  display_name: 'Operator',
  identity_provider: 'local',
  enabled_identity_providers: ['local'],
  password_change_required: false,
  password_policy: { min_length: 12, max_length: 72 },
  idle_expires_at: '2099-01-01T00:00:00Z',
  absolute_expires_at: '2099-01-01T00:00:00Z',
  csrf_token: 'csrf-token',
}

afterEach(() => vi.restoreAllMocks())

const key = sessionQueryOptions().queryKey
const location = { pathname: '/identities', href: '/identities?tab=groups' }

function route(cached?: auth.Session) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retryDelay: 0 } },
  })
  if (cached) queryClient.setQueryData(key, cached)
  return { context: { queryClient }, location }
}

describe('authentication route guards', () => {
  it.each([false, true])(
    'preserves the deep link after a 401 (cached session: %s)',
    async (cached) => {
      vi.spyOn(auth, 'getSession').mockRejectedValue(new ApiError(401, null))
      await expect(
        requireAuthenticatedRoute(route(cached ? session : undefined)),
      ).rejects.toMatchObject({
        options: {
          href: '/auth/login?return_to=%2Fidentities%3Ftab%3Dgroups',
          reloadDocument: true,
        },
      })
    },
  )

  it('replaces a fresh cached identity with the result of revalidation', async () => {
    const changed = {
      ...session,
      user_id: 'another-user',
      csrf_token: 'new-csrf',
    }
    vi.spyOn(auth, 'getSession').mockResolvedValue(changed)
    const input = route(session)
    await expect(requireAuthenticatedRoute(input)).resolves.toEqual({
      session: changed,
    })
    expect(input.context.queryClient.getQueryData(key)).toEqual(changed)
  })

  it.each(['fresh', 'cached'] as const)(
    'enforces a %s password gate without losing the destination',
    async (source) => {
      const gated = { ...session, password_change_required: true }
      const getSession = vi.spyOn(auth, 'getSession')
      if (source === 'fresh') getSession.mockResolvedValue(gated)
      else getSession.mockRejectedValue(new ApiError(503, null))
      const input = route(source === 'cached' ? gated : undefined)
      await expect(requireAuthenticatedRoute(input)).rejects.toMatchObject({
        options: {
          to: '/session/password-change',
          search: { redirect: location.href },
        },
      })
    },
  )

  it.each([true, false])(
    'allows a password change when the gate is %s',
    async (required) => {
      const current = { ...session, password_change_required: required }
      vi.spyOn(auth, 'getSession').mockResolvedValue(current)
      await expect(
        requirePasswordChangeRoute({
          context: route().context,
          location: { pathname: '/session/password-change' },
        }),
      ).resolves.toEqual({ session: current })
    },
  )

  it.each([
    ['protected', requireAuthenticatedRoute],
    ['password-change', requirePasswordChangeRoute],
  ] as const)(
    'preserves cached session data and its transient error for the %s boundary',
    async (_boundary, guard) => {
      vi.spyOn(auth, 'getSession').mockRejectedValue(new ApiError(503, null))
      const input = route(session)
      await expect(guard(input)).resolves.toEqual({ session })
      expect(input.context.queryClient.getQueryState(key)).toMatchObject({
        data: session,
        status: 'error',
        error: expect.objectContaining({ status: 503, kind: 'transient' }),
      })
    },
  )

  it('propagates an outage when there is no session to retain', async () => {
    vi.spyOn(auth, 'getSession').mockRejectedValue(new ApiError(503, null))
    await expect(requireAuthenticatedRoute(route())).rejects.toMatchObject({
      status: 503,
    })
  })

  it.each([403, 404, 422, 429])(
    'never falls back to cached access after HTTP %s',
    async (status) => {
      vi.spyOn(auth, 'getSession').mockRejectedValue(new ApiError(status, null))
      await expect(
        requireAuthenticatedRoute(route(session)),
      ).rejects.toMatchObject({ status })
    },
  )
})
