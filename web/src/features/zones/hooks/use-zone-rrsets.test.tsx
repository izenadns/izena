// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { useState, type ReactNode } from 'react'
import { afterEach, expect, it, vi } from 'vite-plus/test'
import type { Zone } from '../api'
import { useZoneRRsets } from './use-zone-rrsets'

const zone: Zone = {
  id: 'example.test.',
  name: 'example.test.',
  kind: 'primary',
  capabilities: { record_model: 'rrsets' } as Zone['capabilities'] & object,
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

it('uses the zone response for both stored and published values and marks a partial read', async () => {
  let response: Zone = { ...zone, record_inventory_incomplete: true }
  const paths: string[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    paths.push(
      new URL(
        input instanceof Request ? input.url : input,
        'https://izena.test',
      ).pathname,
    )
    return Response.json(response)
  })
  const { result } = renderHook(
    () => useZoneRRsets('environment', 'server', zone),
    { wrapper: Wrapper },
  )
  await waitFor(() => expect(result.current.zoneQuery.isSuccess).toBe(true))
  expect(result.current.projectionReady).toBe(false)
  expect(result.current.rrsets.map(({ type }) => type)).toEqual(['A'])

  response = {
    ...zone,
    published_rrsets: [
      { name: zone.name, type: 'DNSKEY', records: ['public-key'] },
    ],
    dnssec_details: { enabled: true, keys_complete: false },
  }
  await act(async () => {
    await result.current.zoneQuery.refetch()
  })
  await waitFor(() => expect(result.current.projectionReady).toBe(true))
  expect(result.current.rrsets.map(({ type }) => type)).toEqual(['A', 'DNSKEY'])
  expect(paths).toEqual([zonePath, zonePath])
})
