import { QueryClient } from '@tanstack/react-query'
import { isRedirect } from '@tanstack/react-router'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { clearCsrfToken } from '@/lib/api/client'
import type { Session } from '@/features/auth/api'
import {
  requireAuthenticatedRoute,
  requirePasswordChangeRoute,
} from '@/features/auth/guards'
import { sessionQueryOptions } from '@/features/auth/queries'

const session: Session = {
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

afterEach(() => {
  clearCsrfToken()
  vi.restoreAllMocks()
})

function redirectOptions(value: unknown) {
  expect(isRedirect(value)).toBe(true)
  return (
    value as Response & {
      options: {
        to?: string
        href?: string
        search?: unknown
        reloadDocument?: boolean
      }
    }
  ).options
}

describe('authentication route guards', () => {
  it('redirects unauthenticated deep links to the Dex entry with a local return path', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json({ title: 'Authentication required' }, { status: 401 }),
    )
    const queryClient = new QueryClient()
    let rejection: unknown

    try {
      await requireAuthenticatedRoute({
        context: { queryClient },
        location: {
          pathname: '/environments/environment-a',
          href: '/environments/environment-a/access',
        },
      })
    } catch (error) {
      rejection = error
    }

    const options = redirectOptions(rejection)
    expect(options.href).toBe(
      '/auth/login?return_to=%2Fenvironments%2Fenvironment-a%2Faccess',
    )
    expect(options.reloadDocument).toBe(true)
  })

  it('keeps the password-change gate ahead of protected application routes', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json(
        { ...session, password_change_required: true },
        { status: 200 },
      ),
    )
    const queryClient = new QueryClient()
    let rejection: unknown

    try {
      await requireAuthenticatedRoute({
        context: { queryClient },
        location: { pathname: '/environments', href: '/environments' },
      })
    } catch (error) {
      rejection = error
    }

    const options = redirectOptions(rejection)
    expect(options.to).toBe('/session/password-change')
    expect(options.search).toEqual({ redirect: '/environments' })
  })

  it('revalidates a cached session on protected navigation', async () => {
    const get = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => Response.json(session, { status: 200 }))
    const queryClient = new QueryClient()
    await queryClient.fetchQuery(sessionQueryOptions())
    get.mockClear()

    await expect(
      requireAuthenticatedRoute({
        context: { queryClient },
        location: { pathname: '/', href: '/' },
      }),
    ).resolves.toEqual({ session })
    expect(get).toHaveBeenCalledTimes(1)
  })

  it.each([
    ['protected', requireAuthenticatedRoute],
    ['password-change', requirePasswordChangeRoute],
  ] as const)(
    'preserves cached session data and its transient error for the %s boundary',
    async (_boundary, guard) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(
        Response.json({ title: 'Unavailable' }, { status: 503 }),
      )
      const queryClient = new QueryClient({
        defaultOptions: { queries: { retryDelay: 0 } },
      })
      const key = sessionQueryOptions().queryKey
      queryClient.setQueryData(key, session)

      await expect(
        guard({
          context: { queryClient },
          location: { pathname: '/', href: '/' },
        }),
      ).resolves.toEqual({ session })
      expect(queryClient.getQueryState(key)).toMatchObject({
        data: session,
        status: 'error',
        error: expect.objectContaining({ status: 503, kind: 'transient' }),
      })
    },
  )

  it('rejects a transient startup failure without a cached session', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({ title: 'Unavailable' }, { status: 503 }),
    )
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retryDelay: 0 } },
    })

    await expect(
      requireAuthenticatedRoute({
        context: { queryClient },
        location: { pathname: '/', href: '/' },
      }),
    ).rejects.toMatchObject({ status: 503 })
  })

  it.each([403, 404, 422, 429])(
    'rejects a cached session revalidation failure with HTTP %s',
    async (status) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(
        Response.json({ title: 'Request rejected' }, { status }),
      )
      const queryClient = new QueryClient()
      queryClient.setQueryData(sessionQueryOptions().queryKey, session)

      await expect(
        requireAuthenticatedRoute({
          context: { queryClient },
          location: { pathname: '/', href: '/' },
        }),
      ).rejects.toMatchObject({ status })
    },
  )

  it('redirects a cached session rejected by revalidation to sign-in', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({ title: 'Authentication required' }, { status: 401 }),
    )
    const queryClient = new QueryClient()
    queryClient.setQueryData(sessionQueryOptions().queryKey, session)
    const rejection = await requireAuthenticatedRoute({
      context: { queryClient },
      location: { pathname: '/', href: '/' },
    }).catch((error: unknown) => error)

    expect(redirectOptions(rejection)).toMatchObject({
      href: '/auth/login?return_to=%2F',
      reloadDocument: true,
    })
  })

  it('retains a cached password-change gate during transient revalidation', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({ title: 'Unavailable' }, { status: 503 }),
    )
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retryDelay: 0 } },
    })
    queryClient.setQueryData(sessionQueryOptions().queryKey, {
      ...session,
      password_change_required: true,
    })
    const rejection = await requireAuthenticatedRoute({
      context: { queryClient },
      location: { pathname: '/', href: '/' },
    }).catch((error: unknown) => error)

    expect(redirectOptions(rejection)).toMatchObject({
      to: '/session/password-change',
      search: { redirect: '/' },
    })
  })

  it('returns a successfully revalidated identity instead of the cached session', async () => {
    const changed = {
      ...session,
      user_id: 'another-user',
      csrf_token: 'new-csrf',
    }
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(changed))
    const queryClient = new QueryClient()
    queryClient.setQueryData(sessionQueryOptions().queryKey, session)

    await expect(
      requireAuthenticatedRoute({
        context: { queryClient },
        location: { pathname: '/', href: '/' },
      }),
    ).resolves.toEqual({ session: changed })
    expect(
      queryClient.getQueryState(sessionQueryOptions().queryKey),
    ).toMatchObject({ status: 'success', data: changed })
  })

  it('allows password changes for both gated and normal sessions', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json(
        { ...session, password_change_required: true },
        { status: 200 },
      ),
    )
    await expect(
      requirePasswordChangeRoute({
        context: { queryClient: new QueryClient() },
        location: {
          pathname: '/session/password-change',
          href: '/session/password-change',
        },
      }),
    ).resolves.toMatchObject({ session: { password_change_required: true } })

    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json(session, { status: 200 }),
    )
    await expect(
      requirePasswordChangeRoute({
        context: { queryClient: new QueryClient() },
        location: {
          pathname: '/session/password-change',
          href: '/session/password-change',
        },
      }),
    ).resolves.toMatchObject({ session })
  })
})
