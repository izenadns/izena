import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import {
  apiFetch,
  clearCsrfToken,
  getCsrfToken,
  MissingCsrfTokenError,
  setCsrfToken,
} from '@/lib/api/client'

const passwordUrl = '/api/v1/users/me/password'

afterEach(() => {
  clearCsrfToken()
  vi.restoreAllMocks()
})

describe('api client boundary', () => {
  it('sends same-origin cookies for reads', async () => {
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(Response.json({ version: '1.0.0' }))

    await expect(apiFetch('/api/v1/system/version')).resolves.toEqual({
      version: '1.0.0',
    })

    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/system/version',
      expect.objectContaining({ credentials: 'same-origin' }),
    )
  })

  it('adds the current csrf token to mutations', async () => {
    setCsrfToken('csrf-test-token')
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(null, { status: 204 }))

    await expect(
      apiFetch<void>(passwordUrl, { method: 'POST' }),
    ).resolves.toBeUndefined()

    const headers = new Headers(fetch.mock.calls[0]?.[1]?.headers)
    expect(headers.get('X-CSRF-Token')).toBe('csrf-test-token')
    expect(getCsrfToken()).toBe('csrf-test-token')
  })

  it.each(['POST', 'post'])(
    'fails closed when a %s mutation has no csrf token',
    async (method) => {
      const fetch = vi.spyOn(globalThis, 'fetch')

      await expect(apiFetch(passwordUrl, { method })).rejects.toBeInstanceOf(
        MissingCsrfTokenError,
      )
      expect(fetch).not.toHaveBeenCalled()
    },
  )

  it('clears the csrf binding when the server rejects the session', async () => {
    setCsrfToken('expired-csrf-token')
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({ title: 'Unauthorized' }, { status: 401 }),
    )

    await expect(apiFetch('/api/v1/session')).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      kind: 'unauthenticated',
    })
    expect(getCsrfToken()).toBeNull()
  })

  it('normalizes network failures into transient api errors', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(
      new TypeError('network down'),
    )

    await expect(apiFetch('/api/v1/system/version')).rejects.toMatchObject({
      name: 'ApiError',
      status: 503,
      kind: 'transient',
    })
  })

  it.each(['GET', 'POST'])(
    'normalizes an interrupted %s response body without replaying the request',
    async (method) => {
      setCsrfToken('csrf-test-token')
      const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
        new Response(
          new ReadableStream({
            start(controller) {
              controller.error(new TypeError('connection interrupted'))
            },
          }),
          { status: 200 },
        ),
      )

      await expect(
        apiFetch('/api/v1/environments', { method }),
      ).rejects.toMatchObject({
        name: 'ApiError',
        status: 503,
        kind: 'transient',
      })
      expect(fetch).toHaveBeenCalledTimes(1)
      expect(getCsrfToken()).toBe('csrf-test-token')
    },
  )

  it.each(['{', ''])(
    'normalizes an unreadable successful JSON response (%j)',
    async (body) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(body))

      await expect(apiFetch('/api/v1/session')).rejects.toMatchObject({
        name: 'ApiError',
        status: 503,
        kind: 'transient',
      })
    },
  )

  it.each([401, 403, 503])(
    'preserves HTTP %s when its error body is unreadable',
    async (status) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(
        new Response('{', { status }),
      )

      await expect(apiFetch('/api/v1/session')).rejects.toMatchObject({
        name: 'ApiError',
        status,
      })
    },
  )

  it.each(['headers', 'body'])(
    'preserves abort errors while reading response %s',
    async (phase) => {
      const abortError = new DOMException(
        'The operation was aborted',
        'AbortError',
      )
      const fetch = vi.spyOn(globalThis, 'fetch')
      if (phase === 'headers') fetch.mockRejectedValue(abortError)
      else
        fetch.mockResolvedValue(
          new Response(
            new ReadableStream({
              start(controller) {
                controller.error(abortError)
              },
            }),
          ),
        )

      await expect(apiFetch('/api/v1/system/version')).rejects.toBe(abortError)
    },
  )
})
