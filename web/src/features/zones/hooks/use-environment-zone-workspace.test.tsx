// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { useEnvironmentZoneWorkspace } from './use-environment-zone-workspace'

const environmentId = '11111111-1111-4111-8111-111111111111'
const server = {
  id: '22222222-2222-4222-8222-222222222222',
  environment_id: environmentId,
  name: 'Unavailable PowerDNS',
  provider: 'powerdns-authoritative',
  provider_name: 'PowerDNS Authoritative',
  settings: {
    base_url: 'https://dns.example.test/api/v1',
    server_id: 'localhost',
  },
  configured_fields: ['base_url', 'server_id', 'api_key'],
  credential_configured: true,
  last_test_status: 'failed' as const,
  last_test_code: 'timeout',
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('useEnvironmentZoneWorkspace', () => {
  it('does not request zones from a server whose last probe failed', async () => {
    const zoneReads = vi.fn()
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://izena.test').pathname

      if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
        return Promise.resolve(
          Response.json(
            { items: [server], total: 1, limit: 100, offset: 0 },
            { status: 200 },
          ),
        ) as never
      if (
        /^\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/zones$/.test(path)
      ) {
        zoneReads()
        throw new Error('unreachable server was queried')
      }
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(
      () => useEnvironmentZoneWorkspace(environmentId),
      {
        wrapper,
      },
    )

    await waitFor(() => expect(result.current.hasServers).toBe(true))
    expect(result.current.unreachableServers).toHaveLength(1)
    expect(result.current.zoneQueries).toHaveLength(0)
    expect(result.current.zonesPending).toBe(false)
    expect(result.current.zonesPartial).toBe(true)
    expect(zoneReads).not.toHaveBeenCalled()
  })

  it('marks a populated inventory partial when another connection is skipped', async () => {
    const available = {
      ...server,
      id: '33333333-3333-4333-8333-333333333333',
      last_test_status: 'passed',
    }
    const zone = {
      id: 'example.test.',
      name: 'example.test.',
      kind: 'native',
      rrsets: [],
    }
    const zoneReads: string[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://izena.test').pathname

      if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
        return Promise.resolve(
          Response.json(
            { items: [server, available], total: 2 },
            { status: 200 },
          ),
        )
      if (
        /^\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/zones$/.test(path)
      ) {
        zoneReads.push(path.split('/')[6]!)
        return Promise.resolve(
          Response.json({ items: [zone] }, { status: 200 }),
        )
      }
      throw new Error(`unexpected GET ${path}`)
    }) as never)
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(
      () => useEnvironmentZoneWorkspace(environmentId),
      { wrapper },
    )

    await waitFor(() => expect(result.current.entries).toHaveLength(1))
    expect(result.current.entries[0]?.zone).toEqual(zone)
    expect(result.current.zonesPartial).toBe(true)
    expect(zoneReads).toEqual([available.id])
  })

  it('uses the filtered server inventory and effective zone roles for ancestor-only access', async () => {
    const parent = { ...server, last_test_status: 'passed' }
    const zone = {
      id: 'opaque/zone?one',
      name: 'example.test.',
      kind: 'native',
      role: 'operator',
      rrsets: [],
    }
    const read = vi.spyOn(globalThis, 'fetch').mockImplementation(((
      path: string,
    ) => {
      path = new URL(path, 'https://izena.test').pathname

      if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
        return Promise.resolve(
          Response.json({ items: [parent], total: 1 }, { status: 200 }),
        )
      if (/^\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/zones$/.test(path))
        return Promise.resolve(
          Response.json({ items: [zone] }, { status: 200 }),
        )
      throw new Error(`unexpected GET ${path}`)
    }) as never)
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(
      () => useEnvironmentZoneWorkspace(environmentId),
      { wrapper },
    )
    await waitFor(() => expect(result.current.entries).toHaveLength(1))
    expect(result.current.entries[0]).toEqual({
      key: `${parent.id}:${zone.id}`,
      server: parent,
      zone,
    })
    expect(result.current.servers).toEqual([parent])
    expect(result.current.zonesPartial).toBe(false)
    expect(read).toHaveBeenCalledTimes(2)
  })
})
