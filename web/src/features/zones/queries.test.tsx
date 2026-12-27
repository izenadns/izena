// @vitest-environment jsdom

import { serverParent } from '@/features/servers/server-parent'
import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import {
  QueryClient,
  QueryClientProvider,
  QueryObserver,
} from '@tanstack/react-query'
import { ApiError } from '@/lib/api/errors'
import { act, cleanup, renderHook } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { queryKeys } from '@/lib/query/query-keys'
import {
  invalidateZones,
  zoneQueryOptions,
  useDeleteZone,
  usePatchZoneSettings,
  useSaveRRset,
} from './queries'

afterEach(() => {
  clearCsrfToken()

  cleanup()
  vi.restoreAllMocks()
})

describe('zone query options', () => {
  it('joins simultaneous zone reads and bypasses the shared cache after invalidation', async () => {
    const client = new QueryClient()
    const requests: (string | null)[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_, init) => {
      requests.push(new Headers(init?.headers).get('Izena-Allow-Cached'))
      return Response.json({ id: 'one' })
    })
    const options = zoneQueryOptions('env', 'server', 'one')
    await Promise.all([client.fetchQuery(options), client.fetchQuery(options)])
    expect(requests).toEqual(['true'])
    await client.fetchQuery(options)
    await invalidateZones(client, 'env', 'server', 'one')
    await client.fetchQuery(options)
    expect(requests).toEqual(['true', 'true', null])
    client.clear()
  })
})

describe('zone mutations', () => {
  it.each([
    [200, '', true, true],
    [401, '', true, true],
    [422, '', true, true],
    [502, 'dns_provider_outcome_unknown', true, true],
    [503, 'provider_busy', false, false],
    [429, 'provider_rate_limited', false, false],
    [409, 'dns_member_conflict', true, false],
    [412, 'dns_version_mismatch', true, false],
  ] as const)(
    'refreshes audit and affected DNS data after RRset replacement (HTTP %i)',
    async (status, code, refreshDetail, refreshInventory) => {
      const environmentId = 'environment'
      const serverId = 'server'
      const zoneId = 'example.test.'
      const data = {
        name: 'www.example.test.',
        type: 'A',
        ttl: 300,
        records: [{ content: '192.0.2.10' }],
        comments: [],
      }
      vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
        Response.json(
          status === 200
            ? data
            : {
                status,
                code,
                title: 'Failed',
                errors: [],
                detail: 'Request failed',
              },
          { status },
        ),
      )
      const client = new QueryClient()
      const detail = (id: string) =>
        zoneQueryOptions(environmentId, serverId, id, {
          inventory_revision: 'inventory',
          scope_revision: 'scope',
        }).queryKey
      const keys = [
        detail(zoneId),
        queryKeys.items.all(environmentId, serverParent(serverId)),
        queryKeys.environments.census(environmentId),
        queryKeys.parents.catalog(environmentId),
        queryKeys.audit.environment(environmentId, {}),
        queryKeys.audit.parent(environmentId, serverParent(serverId), {}),
      ]
      const sibling = detail('other.test.')
      for (const key of [...keys, sibling]) client.setQueryData(key, {})
      const { result } = renderHook(() => useSaveRRset(), {
        wrapper: ({ children }) => (
          <QueryClientProvider client={client}>{children}</QueryClientProvider>
        ),
      })
      await act(async () => {
        const write = result.current.mutateAsync({
          headers: { 'Izena-Expected-Version': 'A'.repeat(43) },
          environmentId,
          serverId,
          zoneId,
          data,
        })
        if (status === 200) await write
        else await expect(write).rejects.toMatchObject({ status })
      })
      expect(
        keys.map((key) => client.getQueryState(key)?.isInvalidated),
      ).toEqual([
        refreshDetail,
        refreshInventory,
        refreshInventory,
        refreshInventory,
        true,
        true,
      ])
      expect(client.getQueryState(sibling)?.isInvalidated).toBe(false)
      client.clear()
    },
  )

  it('refreshes the open settings revision after an uncertain patch', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      Response.json({ detail: 'Outcome uncertain' }, { status: 502 }),
    )
    const client = new QueryClient()
    const environmentId = 'environment'
    const serverId = 'server'
    const zoneId = 'example.test.'
    const key = [
      ...queryKeys.items.detail(environmentId, serverParent(serverId), zoneId),
      'settings',
      { scope: 'access', inventory: 'updated' },
    ]
    client.setQueryData(key, {})
    const { result } = renderHook(() => usePatchZoneSettings(), {
      wrapper: ({ children }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      ),
    })
    await act(async () => {
      await expect(
        result.current.mutateAsync({
          environmentId,
          serverId,
          zoneId,
          headers: { 'Izena-Expected-Version': 'A'.repeat(43) },
          data: { set: {}, reset: ['soa_edit_api'] },
        }),
      ).rejects.toMatchObject({ status: 502 })
    })
    expect(client.getQueryState(key)?.isInvalidated).toBe(true)
    client.clear()
  })

  it('replaces a pending first read when a draft conflicts', async () => {
    const client = new QueryClient()
    const queryKey = zoneQueryOptions('env', 'server', 'example.test.', {
      scope_revision: 'access',
      inventory_revision: 'new',
    }).queryKey
    const pending = Promise.withResolvers<string>()
    const read = vi
      .fn(async () => 'current')
      .mockReturnValueOnce(pending.promise)
    const observer = new QueryObserver(client, { queryKey, queryFn: read })
    const unsubscribe = observer.subscribe(() => {})
    const refresh = invalidateZones(
      client,
      'env',
      'server',
      'example.test.',
      new ApiError(412, {
        code: 'dns_version_mismatch',
        detail: 'Changed',
        errors: [],
      }),
    )
    pending.resolve('previous')
    await refresh
    expect(client.getQueryData(queryKey)).toBe('current')
    unsubscribe()
    client.clear()
  })

  it.each([
    [204, '', false, true],
    [502, 'dns_provider_outcome_unknown', false, true],
    [503, 'dns_not_dispatched', true, true],
    [429, 'provider_rate_limited', true, true],
    [429, 'provider_rate_limited', false, false],
  ] as const)(
    'refreshes affected grants and detail after deletion (%i, %s, grants removed %s)',
    async (status, code, removed, changed) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
        status === 204
          ? new Response(null, { status })
          : Response.json(
              {
                title: 'Unavailable',
                status,
                code,
                detail: 'Deletion failed',
                grants_removed: removed,
                errors: [],
              },
              { status },
            ),
      )
      const client = new QueryClient()
      const key = queryKeys.items.detail(
        'environment',
        serverParent('server'),
        'example.test.',
      )
      const grants = ['environment', 'alias'].map(queryKeys.environments.grants)
      for (const entry of [key, ...grants]) client.setQueryData(entry, {})
      const { result } = renderHook(() => useDeleteZone(), {
        wrapper: ({ children }) => (
          <QueryClientProvider client={client}>{children}</QueryClientProvider>
        ),
      })
      await act(async () => {
        const write = result.current.mutateAsync({
          environmentId: 'environment',
          serverId: 'server',
          zoneId: 'example.test.',
          headers: { 'Izena-Expected-Version': 'A'.repeat(43) },
        })
        if (status === 204) await write
        else await expect(write).rejects.toMatchObject({ status })
      })
      for (const entry of grants)
        expect(client.getQueryData(entry)).toEqual(changed ? undefined : {})
      if (status === 204) expect(client.getQueryData(key)).toBeUndefined()
      else expect(client.getQueryState(key)?.isInvalidated).toBe(changed)
      client.clear()
    },
  )
})

beforeEach(() => setCsrfToken('test-csrf-token'))
