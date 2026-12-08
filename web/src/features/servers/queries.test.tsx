// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'
import { queryKeys } from '@/lib/query/query-keys'

import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from '@tanstack/react-query'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vite-plus/test'
import { zonesQueryOptions } from '@/features/zones/queries'

import {
  useCreateServer,
  useDeleteServer,
  useTestServer,
  useTestServers,
  useUpdateServer,
  useServerInventory,
} from './queries'

for (const operation of ['update', 'probe', 'bulk'] as const) {
  it.each([200, 503])(
    `${operation} replaces initial pending reads without cancelling siblings (HTTP %i)`,
    async (status) => {
      let releaseOld!: () => void
      const oldRead = new Promise<void>((resolve) => {
        releaseOld = resolve
      })
      let releaseInventory!: () => void
      const inventoryRead = new Promise<void>((resolve) => {
        releaseInventory = resolve
      })
      let releaseSibling!: () => void
      const siblingRead = new Promise<void>((resolve) => {
        releaseSibling = resolve
      })
      let zonesReads = 0
      let inventoryRefreshes = 0
      let mutationResponded = false
      let oldSignal: AbortSignal | null | undefined
      let siblingSignal: AbortSignal | null | undefined
      vi.spyOn(globalThis, 'fetch').mockImplementation(
        async (input, options) => {
          const url =
            typeof input === 'string'
              ? input
              : input instanceof URL
                ? input.href
                : input.url
          if (url.includes('/sibling/zones')) {
            siblingSignal = options?.signal
            await siblingRead
            return Response.json({ items: [] })
          }
          if (url.endsWith('/zones')) {
            zonesReads++
            if (zonesReads === 1) {
              oldSignal = options?.signal
              await oldRead
              return Response.json({
                items: [{ id: 'old.example.', name: 'old.example.' }],
              })
            }
            return Response.json({
              items: [{ id: 'new.example.', name: 'new.example.' }],
            })
          }
          if (url.includes('/servers?')) {
            if (mutationResponded) {
              inventoryRefreshes++
              await inventoryRead
            }
            return Response.json({ items: [], total: 0 })
          }
          mutationResponded = true
          return Response.json(
            status === 200
              ? { id: 'target', status: 'passed' }
              : { detail: 'Outcome unavailable' },
            { status },
          )
        },
      )
      const client = new QueryClient({
        defaultOptions: {
          queries: { retry: false },
          mutations: { retry: false },
        },
      })
      const wrapper = ({ children }: { children: ReactNode }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      )
      const { result } = renderHook(
        () => ({
          zones: useQuery(zonesQueryOptions('environment', 'target')),
          sibling: useQuery(zonesQueryOptions('environment', 'sibling')),
          inventory: useServerInventory('environment'),
          update: useUpdateServer(),
          probe: useTestServer(),
          bulk: useTestServers(),
        }),
        { wrapper },
      )
      let settled: Promise<unknown> | undefined
      try {
        await waitFor(() =>
          expect(result.current.inventory.isSuccess).toBe(true),
        )
        await waitFor(() => expect(siblingSignal).toBeDefined())
        expect(zonesReads).toBe(1)
        act(() => {
          const mutation =
            operation === 'update'
              ? result.current.update.mutateAsync({
                  environmentId: 'environment',
                  serverId: 'target',
                  data: {
                    connection: {
                      provider: 'powerdns-authoritative',
                      secrets: { api_key: 'request-only-placeholder' },
                    },
                  },
                })
              : operation === 'probe'
                ? result.current.probe.mutateAsync({
                    environmentId: 'environment',
                    serverId: 'target',
                  })
                : result.current.bulk.mutateAsync({
                    environmentId: 'environment',
                    serverIds: ['target'],
                  })
          settled = mutation.catch(() => undefined)
        })
        await waitFor(() => expect(inventoryRefreshes).toBe(1))
        // Complete the obsolete response after refresh admission. It must
        // not become fresh data, even if a transport finishes after abort.
        await act(async () => {
          releaseOld()
          releaseInventory()
          await settled
        })
        await waitFor(() =>
          expect(result.current.zones.data?.items[0]?.name).toBe(
            'new.example.',
          ),
        )
        expect(oldSignal?.aborted).toBe(true)
        expect(zonesReads).toBe(2)
        expect(siblingSignal?.aborted).toBe(false)
        expect(result.current.sibling.fetchStatus).toBe('fetching')
        expect(inventoryRefreshes).toBe(1)
        if (operation === 'bulk')
          expect(result.current.bulk.data).toHaveLength(status === 503 ? 1 : 0)
        else expect(result.current[operation].isError).toBe(status === 503)
      } finally {
        releaseOld()
        releaseInventory()
        releaseSibling()
        await settled
        client.clear()
      }
    },
  )
}

afterEach(() => {
  clearCsrfToken()

  cleanup()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

it.each(['create', 'update'] as const)(
  'discards the API key after the %s form resets',
  async (operation) => {
    vi.useFakeTimers()
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json({ id: 'server-id' }, { status: 200 }),
    )
    const client = new QueryClient()
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(
      () => ({ create: useCreateServer(), update: useUpdateServer() }),
      { wrapper },
    )
    await act(async () => {
      await result.current[operation].mutateAsync({
        environmentId: 'environment-id',
        serverId: 'server-id',
        data: {
          name: 'Primary',
          connection: {
            provider: 'powerdns-authoritative',
            settings: {
              base_url: 'https://dns.example.test',
              server_id: 'localhost',
            },
            secrets: { api_key: 'request-only-placeholder' },
          },
        },
      })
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

it('starts another server test while a previous page still has a pending test', async () => {
  let release!: () => void
  const pending = new Promise<void>((resolve) => {
    release = resolve
  })
  const response = Response.json({ status: 'passed' }, { status: 200 })
  const request = vi
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async () => response.clone())
    .mockImplementationOnce(async () => {
      await pending
      return response
    })
  const client = new QueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const first = renderHook(() => useTestServer(), { wrapper })
  let firstRequest!: ReturnType<typeof first.result.current.mutateAsync>
  act(() => {
    firstRequest = first.result.current.mutateAsync({
      environmentId: 'environment',
      serverId: 'server-a',
    })
  })
  await waitFor(() => expect(request).toHaveBeenCalledTimes(1))
  first.unmount()
  const second = renderHook(() => useTestServer(), { wrapper })
  let secondRequest!: ReturnType<typeof second.result.current.mutateAsync>
  act(() => {
    secondRequest = second.result.current.mutateAsync({
      environmentId: 'environment',
      serverId: 'server-b',
    })
  })
  try {
    await waitFor(() => expect(request).toHaveBeenCalledTimes(2))
  } finally {
    await act(async () => {
      release()
      await Promise.all([firstRequest, secondRequest])
    })
    client.clear()
  }
})

it.each([false, true])(
  'refreshes shared inventory and activity once after bulk probes (middle probe fails: %s)',
  async (middleProbeFails) => {
    const requests: string[] = []
    const client = new QueryClient()
    const invalidate = vi.spyOn(client, 'invalidateQueries')
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url =
        typeof input === 'string'
          ? input
          : input instanceof URL
            ? input.href
            : input.url
      expect(invalidate).not.toHaveBeenCalled()
      requests.push(url)
      return Response.json(
        { status: 'passed' },
        { status: middleProbeFails && url.includes('/second/') ? 503 : 200 },
      )
    })
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(() => useTestServers(), { wrapper })
    const serverIds = ['first', 'second', 'third']
    const sibling = queryKeys.zones.all('environment', 'sibling')
    client.setQueryData(sibling, [])
    try {
      let failures!: Awaited<ReturnType<typeof result.current.mutateAsync>>
      await act(async () => {
        failures = await result.current.mutateAsync({
          environmentId: 'environment',
          serverIds,
        })
      })
      expect(requests).toEqual(
        serverIds.map(
          (serverId) =>
            `/api/v1/environments/environment/servers/${serverId}/test`,
        ),
      )
      expect(failures.map(({ serverId }) => serverId)).toEqual(
        middleProbeFails ? ['second'] : [],
      )
      const refreshedKeys = invalidate.mock.calls.map(
        ([filters]) => filters?.queryKey,
      )
      expect(refreshedKeys).toHaveLength(serverIds.length + 3)
      expect(refreshedKeys).toEqual(
        expect.arrayContaining([
          ...serverIds.map((serverId) =>
            queryKeys.servers.detail('environment', serverId),
          ),
          queryKeys.servers.inventories('environment'),
          queryKeys.environments.census('environment'),
          queryKeys.audit.all('environment'),
        ]),
      )
      expect(client.getQueryState(sibling)?.isInvalidated).toBe(false)
    } finally {
      client.clear()
    }
  },
)

for (const operation of ['create', 'update', 'probe'] as const) {
  it.each([200, 503])(
    `${operation} refreshes inventories and only its own server subtree (HTTP %i)`,
    async (status) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(
        Response.json({ id: 'target' }, { status }),
      )
      const client = new QueryClient({
        defaultOptions: { mutations: { retry: false } },
      })
      const keys = {
        catalog: queryKeys.servers.catalog('environment'),
        page: queryKeys.servers.list('environment', 20, 20),
        activity: queryKeys.audit.all('environment'),
        target: queryKeys.servers.detail('environment', 'target'),
        zones: queryKeys.zones.all('environment', 'target'),
        zone: queryKeys.zones.detail('environment', 'target', 'example.'),
        dnssec: queryKeys.dnssec.detail('environment', 'target', 'example.'),
        serverActivity: queryKeys.audit.serverAll('environment', 'target'),
        sibling: queryKeys.servers.detail('environment', 'sibling'),
        siblingZones: queryKeys.zones.all('environment', 'sibling'),
        siblingZone: queryKeys.zones.detail('environment', 'sibling', 'other.'),
        siblingDNSSEC: queryKeys.dnssec.detail(
          'environment',
          'sibling',
          'other.',
        ),
        siblingActivity: queryKeys.audit.serverAll('environment', 'sibling'),
        otherEnvironment: queryKeys.servers.catalog('other-environment'),
      }
      for (const key of Object.values(keys)) client.setQueryData(key, [])
      const wrapper = ({ children }: { children: ReactNode }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      )
      const { result } = renderHook(
        () => ({
          create: useCreateServer(),
          update: useUpdateServer(),
          probe: useTestServer(),
        }),
        { wrapper },
      )
      try {
        await act(async () => {
          const mutation =
            operation === 'probe'
              ? result.current.probe.mutateAsync({
                  environmentId: 'environment',
                  serverId: 'target',
                })
              : result.current[operation].mutateAsync({
                  environmentId: 'environment',
                  serverId: 'target',
                  data: {
                    name: 'Target',
                    connection: {
                      provider: 'powerdns-authoritative',
                      settings: {
                        base_url: 'https://dns.example.test',
                        server_id: 'localhost',
                      },
                      secrets: { api_key: 'request-only-placeholder' },
                    },
                  },
                })
          if (status === 200) await mutation
          else await expect(mutation).rejects.toMatchObject({ status })
        })
        for (const name of ['catalog', 'page', 'activity'] as const)
          expect(client.getQueryState(keys[name])?.isInvalidated).toBe(true)
        for (const name of [
          'target',
          'zones',
          'zone',
          'dnssec',
          'serverActivity',
        ] as const)
          expect(client.getQueryState(keys[name])?.isInvalidated).toBe(
            operation !== 'create' || status === 200,
          )
        for (const name of [
          'sibling',
          'siblingZones',
          'siblingZone',
          'siblingDNSSEC',
          'siblingActivity',
          'otherEnvironment',
        ] as const)
          expect(client.getQueryState(keys[name])?.isInvalidated).toBe(false)
      } finally {
        client.clear()
      }
    },
  )
}

it.each([204, 503])(
  'retains server descendants only when deletion fails (HTTP %i)',
  async (status) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      status === 204
        ? new Response(null, { status })
        : Response.json({ detail: 'Unavailable' }, { status }),
    )
    const client = new QueryClient()
    const key = queryKeys.zones.all('environment', 'server')
    const zones = [{ id: 'example.test.' }]
    client.setQueryData(key, zones)
    const targetKeys = [
      queryKeys.servers.detail('environment', 'server'),
      queryKeys.dnssec.detail('environment', 'server', 'example.'),
      queryKeys.audit.serverAll('environment', 'server'),
    ]
    const inventoryKeys = [
      queryKeys.servers.catalog('environment'),
      queryKeys.servers.list('environment', 20, 0),
      queryKeys.audit.all('environment'),
    ]
    const sibling = queryKeys.zones.detail('environment', 'sibling', 'other.')
    for (const seeded of [...targetKeys, ...inventoryKeys, sibling])
      client.setQueryData(seeded, [])
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(() => useDeleteServer(), { wrapper })
    try {
      await act(async () => {
        const deletion = result.current.mutateAsync({
          environmentId: 'environment',
          serverId: 'server',
        })
        if (status === 204) await deletion
        else await expect(deletion).rejects.toMatchObject({ status })
      })
      if (status === 204) expect(client.getQueryState(key)).toBeUndefined()
      else {
        expect(client.getQueryData(key)).toEqual(zones)
        expect(client.getQueryState(key)?.isInvalidated).toBe(true)
      }
      for (const target of targetKeys) {
        if (status === 204) expect(client.getQueryState(target)).toBeUndefined()
        else expect(client.getQueryState(target)?.isInvalidated).toBe(true)
      }
      for (const inventory of inventoryKeys)
        expect(client.getQueryState(inventory)?.isInvalidated).toBe(true)
      expect(client.getQueryState(sibling)?.isInvalidated).toBe(false)
    } finally {
      client.clear()
    }
  },
)

beforeEach(() => setCsrfToken('test-csrf-token'))
