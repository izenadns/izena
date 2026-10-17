// @vitest-environment jsdom

import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import { queryKeys } from '@/lib/query/query-keys'
import { useUpdateDNSSEC } from './queries'

afterEach(() => {
  clearCsrfToken()

  cleanup()
  vi.restoreAllMocks()
})

describe('DNSSEC mutations', () => {
  it('invalidates live zone state and both audit scopes after an update', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      Response.json({ enabled: true, active: true }, { status: 200 }),
    )

    const queryClient = new QueryClient({
      defaultOptions: { mutations: { retry: false } },
    })
    const environmentId = '11111111-1111-4111-8111-111111111111'
    const serverId = '22222222-2222-4222-8222-222222222222'
    const zoneId = 'example.test.'
    const keys = [
      queryKeys.dnssec.detail(environmentId, serverId, zoneId),
      queryKeys.zones.all(environmentId, serverId),
      queryKeys.zones.detail(environmentId, serverId, zoneId),
      queryKeys.audit.server(environmentId, serverId, { zoneId }),
      queryKeys.audit.server(environmentId, serverId, {}),
      queryKeys.audit.environment(environmentId, { serverId, zoneId }),
    ]
    keys.forEach((key) => queryClient.setQueryData(key, { previous: true }))
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(() => useUpdateDNSSEC(), { wrapper })

    await act(async () => {
      await result.current.mutateAsync({
        environmentId: '11111111-1111-4111-8111-111111111111',
        serverId: '22222222-2222-4222-8222-222222222222',
        zoneId: 'example.test.',
        data: { enabled: true },
      })
    })

    keys.forEach((key) =>
      expect(queryClient.getQueryState(key)?.isInvalidated).toBe(true),
    )
    queryClient.clear()
  })
})

beforeEach(() => setCsrfToken('test-csrf-token'))
