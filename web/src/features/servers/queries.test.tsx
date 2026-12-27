// @vitest-environment jsdom

import { serverParent } from './server-parent'
import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'
import { queryKeys } from '@/lib/query/query-keys'
import {
  QueryClient,
  QueryClientProvider,
  QueryObserver,
} from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vite-plus/test'

import {
  useCreateServer,
  useDeleteServer,
  useTestServer,
  useTestServers,
  useUpdateServer,
} from './queries'

const environmentId = 'environment'
const serverId = 'target'
const target = { environmentId, serverId }
const registration = {
  ...target,
  data: {
    name: 'Primary',
    connection: {
      provider: 'fixture-dns',
      settings: { base_url: 'https://dns.example.test' },
      secrets: { api_key: 'request-only-placeholder' },
    },
  },
}

beforeEach(() => setCsrfToken('test-csrf-token'))
afterEach(() => {
  cleanup()
  clearCsrfToken()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

function serverQueries() {
  const client = new QueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  return { client, wrapper }
}

it('replaces an in-flight zone read after an unconfirmed server edit without cancelling a sibling', async () => {
  const { client, wrapper } = serverQueries()
  const previous = Promise.withResolvers<string>()
  const other = Promise.withResolvers<string>()
  const key = queryKeys.items.all(environmentId, serverParent(serverId))
  const sibling = queryKeys.items.all(environmentId, serverParent('sibling'))
  const read = vi
    .fn(async () => 'current')
    .mockReturnValueOnce(previous.promise)
  const observer = new QueryObserver(client, { queryKey: key, queryFn: read })
  const unsubscribe = observer.subscribe(() => {})
  const pending = client.fetchQuery({
    queryKey: sibling,
    queryFn: () => other.promise,
  })
  const { result } = renderHook(useUpdateServer, { wrapper })
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(
    Response.json({ detail: 'Unavailable' }, { status: 503 }),
  )
  try {
    expect(read).toHaveBeenCalledOnce()
    await act(async () => {
      await expect(
        result.current.mutateAsync(registration),
      ).rejects.toMatchObject({ status: 503 })
    })
    previous.resolve('obsolete')
    other.resolve('unrelated')
    expect(await pending).toBe('unrelated')
    expect(client.getQueryData(key)).toBe('current')
  } finally {
    previous.resolve('obsolete')
    other.resolve('unrelated')
    unsubscribe()
    client.clear()
  }
})

it.each(['create', 'update'] as const)(
  'discards the API key after the %s form resets',
  async (operation) => {
    vi.useFakeTimers()
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({ id: serverId }),
    )
    const { client, wrapper } = serverQueries()
    const { result } = renderHook(
      () => ({ create: useCreateServer(), update: useUpdateServer() }),
      { wrapper },
    )
    await act(async () => {
      await result.current[operation].mutateAsync(registration)
    })
    expect(client.getMutationCache().getAll()).toHaveLength(1)
    await act(async () => {
      result.current[operation].reset()
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(client.getMutationCache().getAll()).toHaveLength(0)
    client.clear()
  },
)

it.each([
  ['create', 201, true],
  ['create', 503, false],
  ['update', 503, true],
  ['probe', 200, true],
  ['bulk', 503, true],
] as const)(
  '%s refreshes just the affected server and shared activity (HTTP %i)',
  async (operation, status, refreshTarget) => {
    const { client, wrapper } = serverQueries()
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json(
        status >= 400
          ? { detail: 'Unavailable' }
          : { id: serverId, status: 'passed' },
        { status },
      ),
    )
    const shared = [
      queryKeys.parents.catalog(environmentId),
      queryKeys.environments.census(environmentId),
      queryKeys.audit.all(environmentId),
    ]
    const affected = [
      queryKeys.parents.detail(environmentId, serverParent(serverId)),
      queryKeys.items.all(environmentId, serverParent(serverId)),
      queryKeys.items.detail(environmentId, serverParent(serverId), 'example.'),
      queryKeys.audit.parentAll(environmentId, serverParent(serverId)),
    ]
    const unrelated = [
      queryKeys.items.detail(environmentId, serverParent('sibling'), 'other.'),
      queryKeys.audit.parentAll(environmentId, serverParent('sibling')),
      queryKeys.parents.catalog('elsewhere'),
    ]
    for (const key of [...shared, ...affected, ...unrelated])
      client.setQueryData(key, [])
    const { result } = renderHook(
      () => ({
        create: useCreateServer(),
        update: useUpdateServer(),
        probe: useTestServer(),
        bulk: useTestServers(),
      }),
      { wrapper },
    )
    await act(async () => {
      if (operation === 'bulk') {
        const failures = await result.current.bulk.mutateAsync({
          environmentId,
          serverIds: [serverId],
        })
        expect(failures.map((f) => f.serverId)).toEqual([serverId])
        return
      }
      const write =
        operation === 'probe'
          ? result.current.probe.mutateAsync(target)
          : result.current[operation].mutateAsync(registration)
      if (status >= 400) await expect(write).rejects.toMatchObject({ status })
      else await write
    })
    for (const key of shared)
      expect(client.getQueryState(key)?.isInvalidated).toBe(true)
    for (const key of affected)
      expect(client.getQueryState(key)?.isInvalidated).toBe(refreshTarget)
    for (const key of unrelated)
      expect(client.getQueryState(key)?.isInvalidated).toBe(false)
    client.clear()
  },
)

it.each([204, 503])(
  'removes descendants only after a confirmed deletion (HTTP %i)',
  async (status) => {
    const { client, wrapper } = serverQueries()
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      status === 204
        ? new Response(null, { status })
        : Response.json({ detail: 'Unavailable' }, { status }),
    )
    const affected = [
      queryKeys.items.detail(environmentId, serverParent(serverId), 'example.'),
      queryKeys.audit.parentAll(environmentId, serverParent(serverId)),
    ]
    const sibling = queryKeys.items.detail(
      environmentId,
      serverParent('sibling'),
      'other.',
    )
    const catalog = queryKeys.parents.catalog(environmentId)
    for (const key of [...affected, catalog, sibling])
      client.setQueryData(key, ['existing'])
    const { result } = renderHook(useDeleteServer, { wrapper })
    await act(async () => {
      const deletion = result.current.mutateAsync(target)
      if (status === 204) await deletion
      else await expect(deletion).rejects.toMatchObject({ status })
    })
    for (const key of affected) {
      if (status === 204) expect(client.getQueryState(key)).toBeUndefined()
      else
        expect(client.getQueryState(key)).toMatchObject({
          data: ['existing'],
          isInvalidated: true,
        })
    }
    expect(client.getQueryState(catalog)?.isInvalidated).toBe(true)
    expect(client.getQueryState(sibling)?.isInvalidated).toBe(false)
    client.clear()
  },
)
