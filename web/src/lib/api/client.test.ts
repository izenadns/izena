import { afterEach, expect, it, vi } from 'vite-plus/test'

import {
  apiFetch,
  clearCsrfToken,
  getCsrfToken,
  setCsrfToken,
  MissingCsrfTokenError,
} from './client'
import { deletePersonalToken, grantGlobalAdministrator } from './openapi.gen'

afterEach(() => {
  clearCsrfToken()
  vi.restoreAllMocks()
})

it('accepts a mutation queued with an empty 202 response', async () => {
  setCsrfToken('csrf-test-token')
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(
    new Response('', { status: 202 }),
  )
  await expect(
    apiFetch('/api/v1/example', { method: 'POST' }),
  ).resolves.toBeUndefined()
})

it('keeps API requests on the application origin and returns the JSON body', async () => {
  const capabilities = { is_system_admin: true }
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(capabilities))
  await expect(
    apiFetch('/api/v1/system/capabilities', {
      credentials: 'include',
      mode: 'cors',
      redirect: 'follow',
    }),
  ).resolves.toEqual(capabilities)
  expect(fetch).toHaveBeenCalledWith('/api/v1/system/capabilities', {
    headers: new Headers(),
    credentials: 'same-origin',
    mode: 'same-origin',
    redirect: 'error',
  })
})

it.each([
  [204, null],
  [200, ''],
  [200, '{'],
] as const)(
  'rejects an unreadable session response (%i, %j)',
  async (status, body) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(body, { status }),
    )
    await expect(apiFetch('/api/v1/session')).rejects.toMatchObject({
      status: 503,
      kind: 'transient',
    })
  },
)

it('accepts empty credential deletion and grant responses with the caller’s CSRF binding', async () => {
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
  const id = crypto.randomUUID()
  const csrf = crypto.randomUUID()
  setCsrfToken(csrf)
  await expect(deletePersonalToken(id)).resolves.toBeUndefined()
  await expect(
    grantGlobalAdministrator('service_account', id),
  ).resolves.toBeUndefined()
  expect(fetch.mock.calls.map(([, options]) => options?.method)).toEqual([
    'DELETE',
    'PUT',
  ])
  for (const [, options] of fetch.mock.calls) {
    expect(new Headers(options?.headers).get('X-CSRF-Token')).toBe(csrf)
    expect(options?.credentials).toBe('same-origin')
  }
})

it.each(['POST', 'post'])(
  'withholds a %s without a CSRF binding',
  async (method) => {
    const fetch = vi.spyOn(globalThis, 'fetch')
    await expect(
      apiFetch('/api/v1/users/me/password', { method }),
    ).rejects.toBeInstanceOf(MissingCsrfTokenError)
    expect(fetch).not.toHaveBeenCalled()
  },
)

it('clears the browser binding on 401 and withholds unbound writes', async () => {
  const fetch = vi
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(new Response(null, { status: 401 }))
  setCsrfToken(crypto.randomUUID())
  await expect(apiFetch('/api/v1/session')).rejects.toMatchObject({
    status: 401,
    kind: 'unauthenticated',
  })
  expect(getCsrfToken()).toBeNull()
  await expect(deletePersonalToken(crypto.randomUUID())).rejects.toBeInstanceOf(
    MissingCsrfTokenError,
  )
  expect(fetch).toHaveBeenCalledOnce()
})

it.each([401, 403, 503])(
  'preserves HTTP %s when its error body is unreadable',
  async (status) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('{', { status }),
    )
    await expect(apiFetch('/api/v1/session')).rejects.toMatchObject({ status })
  },
)

it.each(['GET', 'POST'])(
  'never replays an interrupted %s response or clears its CSRF binding',
  async (method) => {
    setCsrfToken('csrf-test-token')
    const response = new Response()
    vi.spyOn(response, 'json').mockRejectedValue(
      new TypeError('connection interrupted'),
    )
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response)
    await expect(apiFetch('/api/v1/groups', { method })).rejects.toMatchObject({
      status: 503,
      kind: 'transient',
    })
    expect(fetch).toHaveBeenCalledOnce()
    expect(getCsrfToken()).toBe('csrf-test-token')
  },
)

it('normalizes a transport failure without exposing network details', async () => {
  vi.spyOn(globalThis, 'fetch').mockRejectedValue(
    new TypeError('private network details'),
  )
  await expect(apiFetch('/api/v1/session')).rejects.toMatchObject({
    status: 503,
    kind: 'transient',
    message: 'The service is temporarily unavailable. Try again shortly.',
  })
})

it.each(['headers', 'body', 'problem'])(
  'preserves cancellation while reading response %s',
  async (phase) => {
    const abort = new DOMException('The operation was aborted', 'AbortError')
    const fetch = vi.spyOn(globalThis, 'fetch')
    if (phase === 'headers') fetch.mockRejectedValue(abort)
    else {
      const response = new Response(null, {
        status: phase === 'problem' ? 403 : 200,
      })
      vi.spyOn(response, 'json').mockRejectedValue(abort)
      fetch.mockResolvedValue(response)
    }
    await expect(apiFetch('/api/v1/session')).rejects.toBe(abort)
  },
)
