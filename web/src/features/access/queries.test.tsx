// @vitest-environment jsdom

import * as transport from '@/lib/api/client'
import { useCreateEnvironmentGrant } from '@/features/access/queries'
import { queryKeys } from '@/lib/query/query-keys'
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from '@tanstack/react-query'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

function setup() {
  const client = new QueryClient({
    defaultOptions: { mutations: { retry: false } },
  })
  const alpha = queryKeys.audit.environment('alpha', { limit: 20 })
  const beta = queryKeys.audit.server('beta', 'server', { limit: 20 })
  for (const key of [alpha, beta])
    client.setQueryData(key, { items: [], next_cursor: null })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  return { client, alpha, beta, wrapper }
}

describe('writes refresh audit events', () => {
  it('an access grant refreshes events with the authorization-dependent resources', async () => {
    vi.spyOn(transport, 'apiFetch').mockResolvedValue({} as never)
    const { client, alpha, beta, wrapper } = setup()
    const { result } = renderHook(() => useCreateEnvironmentGrant(), {
      wrapper,
    })
    await act(async () => {
      await result.current.mutateAsync({
        environmentId: 'alpha',
        data: {
          principal_kind: 'user',
          principal_id: 'user',
          role: 'viewer',
          scope: 'all_zones',
        },
      })
    })
    expect(client.getQueryState(alpha)?.isInvalidated).toBe(true)
    expect(client.getQueryState(beta)?.isInvalidated).toBe(true)
  })
})

it('grant changes refresh mounted server and zone permissions before settling', async () => {
  const { client, wrapper } = setup()
  let role = 'owner'
  const change = async () => {
    role = 'viewer'
    return {} as never
  }
  vi.spyOn(transport, 'apiFetch').mockImplementation(change)
  const { result } = renderHook(
    () => ({
      server: useQuery({
        queryKey: queryKeys.servers.detail('alpha', 'server'),
        queryFn: async () => ({ role }),
        initialData: { role: 'owner' },
        staleTime: Infinity,
      }),
      zone: useQuery({
        queryKey: queryKeys.zones.detail('alpha', 'server', 'example.'),
        queryFn: async () => ({ role }),
        initialData: { role: 'owner' },
        staleTime: Infinity,
      }),
      grant: useCreateEnvironmentGrant(),
    }),
    { wrapper },
  )
  expect(result.current.server.data.role).toBe('owner')
  expect(result.current.zone.data.role).toBe('owner')
  await act(async () => {
    await result.current.grant.mutateAsync({
      environmentId: 'alpha',
      data: {
        principal_kind: 'user',
        principal_id: 'user',
        role: 'viewer',
        scope: 'all_zones',
      },
    })
  })
  expect(
    client.getQueryData(queryKeys.servers.detail('alpha', 'server')),
  ).toEqual({
    role: 'viewer',
  })
  expect(
    client.getQueryData(queryKeys.zones.detail('alpha', 'server', 'example.')),
  ).toEqual({
    role: 'viewer',
  })
  await waitFor(() => {
    expect(result.current.server.data.role).toBe('viewer')
    expect(result.current.zone.data.role).toBe('viewer')
  })
  client.clear()
})
