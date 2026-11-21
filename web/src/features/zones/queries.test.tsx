// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { queryKeys } from '@/lib/query/query-keys'
import {
  useDeleteZone,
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
  it('refreshes zone details, inventory and audit after replacing an rrset', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json(
        {
          name: 'www.example.test.',
          type: 'A',
          ttl: 300,
          records: [{ content: '192.0.2.10', disabled: false }],
          comments: [],
        },
        { status: 200 },
      ),
    )

    const queryClient = new QueryClient({
      defaultOptions: { mutations: { retry: false } },
    })
    const invalidate = vi
      .spyOn(queryClient, 'invalidateQueries')
      .mockResolvedValue()
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(() => useReplaceRRset(), { wrapper })
    const environmentId = '11111111-1111-4111-8111-111111111111'
    const serverId = '22222222-2222-4222-8222-222222222222'

    await act(async () => {
      await result.current.mutateAsync({
        environmentId: environmentId,
        serverId: serverId,
        zoneId: 'example.test.',
        data: {
          name: 'www.example.test.',
          type: 'A',
          ttl: 300,
          records: [{ content: '192.0.2.10' }],
          comments: [],
        },
      })
    })

    expect(invalidate).toHaveBeenCalledWith({
      queryKey: queryKeys.zones.detail(
        environmentId,
        serverId,
        'example.test.',
      ),
    })
    expect(invalidate).toHaveBeenCalledWith({
      queryKey: queryKeys.zones.all(environmentId, serverId),
      exact: true,
    })
    expect(invalidate).toHaveBeenCalledWith({
      queryKey: queryKeys.audit.all(environmentId),
    })
    queryClient.clear()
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
