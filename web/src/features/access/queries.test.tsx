// @vitest-environment jsdom

import * as transport from '@/lib/api/client'
import {
  invalidateAuthorizationQueries,
  useCreateEnvironmentGrant,
} from '@/features/access/queries'
import { auditFilterChoiceQueryOptions } from '@/features/audit/queries'
import { queryKeys } from '@/lib/query/query-keys'
import {
  QueryClient,
  QueryClientProvider,
  useQueries,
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
  const alpha = auditFilterChoiceQueryOptions('alpha', 'actor').queryKey
  const beta = auditFilterChoiceQueryOptions('beta', 'action').queryKey
  for (const key of [alpha, beta]) client.setQueryData(key, [])
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  return { client, alpha, beta, wrapper }
}

describe('writes refresh audit choices', () => {
  it('an access grant refreshes choices with the authorization-dependent resources', async () => {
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
          scope: 'environment',
        },
      })
    })
    expect(client.getQueryState(alpha)?.isInvalidated).toBe(true)
    expect(client.getQueryState(beta)?.isInvalidated).toBe(true)
  })
})

it('grant changes refresh mounted permissions before settling', async () => {
  const { client, wrapper } = setup()
  const keys = [
    queryKeys.environments.detail('alpha'),
    queryKeys.environments.grants('alpha'),
    queryKeys.parents.detail('alpha', { kind: 'fixture', id: 'parent' }),
    queryKeys.items.detail(
      'alpha',
      { kind: 'fixture', id: 'parent' },
      'example',
    ),
  ]
  let role = 'owner'
  const change = async () => {
    role = 'viewer'
    return {} as never
  }
  vi.spyOn(transport, 'apiFetch').mockImplementation(change)
  const { result } = renderHook(
    () => ({
      permissions: useQueries({
        queries: keys.map((queryKey) => ({
          queryKey,
          queryFn: async () => ({ role }),
          initialData: { role: 'owner' },
          staleTime: Infinity,
        })),
      }),
      grant: useCreateEnvironmentGrant(),
    }),
    { wrapper },
  )
  for (const query of result.current.permissions)
    expect(query.data).toEqual({ role: 'owner' })
  await act(async () => {
    await result.current.grant.mutateAsync({
      environmentId: 'alpha',
      data: {
        principal_kind: 'user',
        principal_id: 'user',
        role: 'viewer',
        scope: 'environment',
      },
    })
  })
  for (const key of keys)
    expect(client.getQueryData(key)).toEqual({ role: 'viewer' })
  await waitFor(() => {
    for (const query of result.current.permissions)
      expect(query.data).toEqual({ role: 'viewer' })
  })
  client.clear()
})

it('global user changes invalidate inactive historical choices in every audit scope', async () => {
  const client = new QueryClient()
  const keys = [
    [...queryKeys.audit.all('alpha'), 'filter-choices', 'actor'],
    queryKeys.audit.environment('alpha', { limit: 5 }),
    [...queryKeys.audit.all('beta'), 'trail', {}],
    queryKeys.environments.catalog,
    [
      ...queryKeys.audit.parentAll('alpha', { kind: 'fixture', id: 'parent' }),
      { limit: 5 },
    ],
    queryKeys.parents.catalog('alpha'),
  ]
  for (const key of keys) client.setQueryData(key, [])
  await invalidateAuthorizationQueries(client)
  for (const key of keys)
    expect(client.getQueryState(key)?.isInvalidated).toBe(true)
})
