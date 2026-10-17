// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { useState, type ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'
import { queryKeys } from '@/lib/query/query-keys'
import type { Zone } from '../api'
import { useZoneRRsets } from './use-zone-rrsets'

const zone: Zone = {
  id: 'example.test.',
  name: 'example.test.',
  kind: 'primary',
  rrsets: [
    {
      name: 'example.test.',
      type: 'A',
      ttl: 300,
      records: [{ content: '192.0.2.1', disabled: false }],
      comments: [],
    },
  ],
}
const zonePath =
  '/api/v1/environments/environment/servers/server/zones/example.test.'
const dnssecPath = `${zonePath}/dnssec`
const publishedKeys = [
  {
    id: 1,
    key_type: 'csk',
    active: true,
    published: true,
    key_tag: 1,
    dnskey: 'public-dnskey',
    ds: ['public-ds'],
  },
]
function Wrapper({ children }: { children: ReactNode }) {
  const [client] = useState(
    () => new QueryClient({ defaultOptions: { queries: { retry: false } } }),
  )
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})
describe('shared zone RRset presentation', () => {
  it.each([false, true])(
    'uses requested metadata while the zone reports signing=%s',
    async (reportedSigning) => {
      const enabled = !reportedSigning
      let releaseMetadata = () => {}
      const metadataGate = new Promise<void>((resolve) => {
        releaseMetadata = resolve
      })
      let metadataUnavailable = false
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (path) => {
        const pathname = new URL(
          path instanceof Request ? path.url : path,
          'https://izena.test',
        ).pathname
        if (pathname === zonePath)
          return Response.json({ ...zone, dnssec: reportedSigning })
        await metadataGate
        return metadataUnavailable
          ? Response.json({ status: 503 }, { status: 503 })
          : Response.json({ enabled, keys: enabled ? publishedKeys : [] })
      })
      const { result } = renderHook(
        () =>
          useZoneRRsets(
            'environment',
            'server',
            { ...zone, dnssec: reportedSigning },
            { inspectDNSSEC: true },
          ),
        { wrapper: Wrapper },
      )
      await waitFor(() => expect(result.current.zoneQuery.isSuccess).toBe(true))
      expect(result.current.dnssecQuery.isPending).toBe(true)
      expect(result.current.signing).toBeUndefined()
      expect(result.current.projectionReady).toBe(false)

      await act(async () => releaseMetadata())
      await waitFor(() => expect(result.current.projectionReady).toBe(true))
      expect(result.current.signing).toBe(enabled)
      expect(result.current.rrsets.map((rrset) => rrset.type)).toEqual(
        enabled ? ['A', 'DNSKEY', 'DS'] : ['A'],
      )

      metadataUnavailable = true
      await act(async () => {
        await result.current.dnssecQuery.refetch()
      })
      await waitFor(() => expect(result.current.dnssecQuery.isError).toBe(true))
      expect(result.current.dnssecQuery.data?.enabled).toBe(enabled)
      expect(result.current.signing).toBeUndefined()
      expect(result.current.projectionReady).toBe(false)
      expect(result.current.rrsets.map((rrset) => rrset.type)).toEqual(['A'])
    },
  )
  it('resolves an absent current flag despite an old unsigned index and clears counts after a failed refresh', async () => {
    let failZoneRead = false
    const reads: string[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://izena.test').pathname

      reads.push(path)
      if (path === zonePath && failZoneRead)
        return Promise.reject(new Error('Zone read unavailable'))
      return Promise.resolve(
        Response.json(
          path === zonePath
            ? zone
            : {
                enabled: true,
                keys: [
                  {
                    id: 1,
                    key_type: 'csk',
                    active: true,
                    published: true,
                    key_tag: 1,
                    dnskey: 'public-dnskey',
                    ds: ['public-ds'],
                  },
                ],
              },
          { status: 200 },
        ),
      )
    }) as never)
    const { result } = renderHook(
      () => ({
        counts: useZoneRRsets('environment', 'server', {
          ...zone,
          dnssec: false,
        }),
        inspector: useZoneRRsets(
          'environment',
          'server',
          { ...zone, dnssec: false },
          {
            inspectDNSSEC: true,
          },
        ),
      }),
      { wrapper: Wrapper },
    )
    await waitFor(() =>
      expect(result.current.counts.projectionReady).toBe(true),
    )
    await waitFor(() =>
      expect(result.current.inspector.projectionReady).toBe(true),
    )
    expect(result.current.counts.rrsets.map((rrset) => rrset.type)).toEqual([
      'A',
      'DNSKEY',
      'DS',
    ])
    expect(result.current.inspector.rrsets).toEqual(
      result.current.counts.rrsets,
    )
    expect(reads.filter((path) => path === dnssecPath)).toHaveLength(1)
    failZoneRead = true
    await act(async () => {
      await result.current.counts.zoneQuery.refetch()
    })
    await waitFor(() =>
      expect(result.current.counts.zoneQuery.isError).toBe(true),
    )
    expect(result.current.counts.projectionReady).toBe(false)
    expect(result.current.inspector.projectionReady).toBe(false)
  })
  it('counts a reported unsigned zone without reading cached signing metadata or requesting it', async () => {
    const unsigned = { ...zone, dnssec: false }
    const reads: string[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://izena.test').pathname

      reads.push(path)
      return Promise.resolve(Response.json(unsigned, { status: 200 }))
    }) as never)
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    client.setQueryData(
      queryKeys.dnssec.detail('environment', 'server', zone.id),
      { enabled: true, keys: publishedKeys },
    )
    const { result } = renderHook(
      () => useZoneRRsets('environment', 'server', unsigned),
      {
        wrapper: ({ children }) => (
          <QueryClientProvider client={client}>{children}</QueryClientProvider>
        ),
      },
    )
    await waitFor(() => expect(result.current.zoneQuery.isSuccess).toBe(true))
    expect(result.current.signing).toBe(false)
    expect(result.current.projectionReady).toBe(true)
    expect(result.current.rrsets).toHaveLength(1)
    expect(reads.every((path) => path === zonePath)).toBe(true)
  })
})
