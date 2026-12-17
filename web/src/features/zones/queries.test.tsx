// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { queryKeys } from '@/lib/query/query-keys'
import {
  zoneQueryOptions,
  useDeleteZone,
  usePatchZoneSettings,
  useZoneAction,
  useReplaceRRset,
  zonesQueryOptions,
} from './queries'

afterEach(() => {
  clearCsrfToken()

  cleanup()
  vi.restoreAllMocks()
})

describe('zone query options', () => {
  it('can pause reads for a server with a failed probe', () => {
    expect(
      zonesQueryOptions('environment', 'server', { enabled: false }).enabled,
    ).toBe(false)
  })
})

describe('zone mutations', () => {
  it.each([200, 401, 422, 502])(
    'refreshes the affected zone, inventory and audit after RRset replacement (HTTP %i)',
    async (status) => {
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
          status === 200 ? data : { status, detail: 'Request failed' },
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
        queryKeys.zones.all(environmentId, serverId),
        queryKeys.environments.census(environmentId),
        queryKeys.audit.environment(environmentId, {}),
        queryKeys.audit.server(environmentId, serverId, {}),
      ]
      const sibling = detail('other.test.')
      for (const key of [...keys, sibling]) client.setQueryData(key, {})
      const { result } = renderHook(() => useReplaceRRset(), {
        wrapper: ({ children }) => (
          <QueryClientProvider client={client}>{children}</QueryClientProvider>
        ),
      })
      await act(async () => {
        const write = result.current.mutateAsync({
          environmentId,
          serverId,
          zoneId,
          data,
        })
        if (status === 200) await write
        else await expect(write).rejects.toMatchObject({ status })
      })
      for (const key of keys)
        expect(client.getQueryState(key)?.isInvalidated).toBe(true)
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
      ...queryKeys.zones.settings(environmentId, serverId, zoneId),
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
          data: { set: {}, reset: ['soa_edit_api'] },
        }),
      ).rejects.toMatchObject({ status: 502 })
    })
    expect(client.getQueryState(key)?.isInvalidated).toBe(true)
    client.clear()
  })

  it('retains and refreshes selected detail when deletion fails', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json(
        {
          title: 'Unavailable',
          status: 503,
          detail: 'Outcome unknown',
          errors: [],
        },
        { status: 503 },
      ),
    )
    const queryClient = new QueryClient({
      defaultOptions: { mutations: { retry: false } },
    })
    const key = queryKeys.zones.detail('environment', 'server', 'example.test.')
    queryClient.setQueryData(key, { id: 'example.test.', rrsets: [] })
    const invalidate = vi
      .spyOn(queryClient, 'invalidateQueries')
      .mockResolvedValue()
    const remove = vi.spyOn(queryClient, 'removeQueries')
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(() => useDeleteZone(), { wrapper })
    await act(async () => {
      await expect(
        result.current.mutateAsync({
          environmentId: 'environment',
          serverId: 'server',
          zoneId: 'example.test.',
        }),
      ).rejects.toThrow('Outcome unknown')
    })
    expect(remove).not.toHaveBeenCalled()
    expect(queryClient.getQueryData(key)).toBeDefined()
    expect(invalidate).toHaveBeenCalledWith({ queryKey: key })
    queryClient.clear()
  })
})

describe('DNS workflow invalidation', () => {
  it('refreshes both audit scopes and DNSSEC data after notify', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json({ status: 'completed' }, { status: 200 }),
    )
    const client = new QueryClient({
      defaultOptions: { mutations: { retry: false } },
    })
    const environmentId = 'environment'
    const serverId = 'server'
    const zoneId = 'example.test.'
    const keys = [
      queryKeys.audit.environment(environmentId, { serverId, zoneId }),
      queryKeys.audit.server(environmentId, serverId, {}),
      queryKeys.zones.all(environmentId, serverId),
      queryKeys.dnssec.detail(environmentId, serverId, zoneId),
    ]
    keys.forEach((key) => client.setQueryData(key, { previous: true }))
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(() => useZoneAction(), { wrapper })
    await act(async () => {
      await result.current.mutateAsync({
        environmentId,
        serverId,
        zoneId,
        action: 'notify',
      })
    })
    keys.forEach((key) =>
      expect(client.getQueryState(key)?.isInvalidated).toBe(true),
    )
    client.clear()
  })
})

beforeEach(() => setCsrfToken('test-csrf-token'))
