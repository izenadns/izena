import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { clearCsrfToken, getCsrfToken, setCsrfToken } from '@/lib/api/client'
import { getSession, logoutSession } from './api'

afterEach(() => {
  clearCsrfToken()
  vi.restoreAllMocks()
})

describe('session mutations', () => {
  it('logs out through the public auth route with the session csrf token', async () => {
    setCsrfToken('csrf-token')
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(null, { status: 200 }))

    await expect(logoutSession()).resolves.toBe('signed_out')

    const [input, init] = fetch.mock.calls[0] ?? []
    expect(input).toBe('/auth/logout')
    expect(init).toMatchObject({
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': 'csrf-token' },
    })
    expect(getCsrfToken()).toBeNull()
  })

  it('verifies the session and submits logout when the csrf cache is empty', async () => {
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json({ csrf_token: 'fresh-token' }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))

    await expect(logoutSession()).resolves.toBe('signed_out')
    expect(fetch).toHaveBeenNthCalledWith(
      1,
      '/api/v1/session',
      expect.anything(),
    )
    expect(fetch).toHaveBeenNthCalledWith(
      2,
      '/auth/logout',
      expect.objectContaining({ headers: { 'X-CSRF-Token': 'fresh-token' } }),
    )
  })

  it('reports expiry when the server rejects a session with no cached csrf token', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(null, { status: 401 }),
    )

    await expect(logoutSession()).resolves.toBe('expired')
  })

  it('keeps the token available when logout fails so the user can retry', async () => {
    setCsrfToken('csrf-token')
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(null, { status: 503 }),
    )

    await expect(logoutSession()).rejects.toMatchObject({ status: 503 })
    expect(getCsrfToken()).toBe('csrf-token')
  })

  it('clears a rejected csrf token so a retry obtains a fresh one', async () => {
    setCsrfToken('csrf-token')
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(null, { status: 403 }),
    )

    await expect(logoutSession()).rejects.toMatchObject({ status: 403 })
    expect(getCsrfToken()).toBeNull()
  })
})

describe('session adapter', () => {
  it('reads the session without installing another account’s csrf token', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({
        user_id: '11111111-1111-4111-8111-111111111111',
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        enabled_identity_providers: ['local', 'oidc'],
        password_policy: { min_length: 12, max_length: 72 },
        csrf_token: 'csrf-token',
        idle_expires_at: '2099-01-01T00:00:00Z',
        absolute_expires_at: '2099-01-02T00:00:00Z',
      }),
    )

    setCsrfToken('current-token')
    const session = await getSession()

    expect(session.user_id).toBe('11111111-1111-4111-8111-111111111111')
    expect(session.csrf_token).toBe('csrf-token')
    expect(getCsrfToken()).toBe('current-token')
  })
})
