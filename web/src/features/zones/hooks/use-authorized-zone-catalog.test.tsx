// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { serverParent } from '@/features/servers/server-parent'
import { targetKey } from '@/lib/resources'
import { useAuthorizedZoneCatalog } from './use-authorized-zone-catalog'
import { zoneChoiceOptions } from '../zone-choice-options'

const environmentId = '11111111-1111-4111-8111-111111111111'
const server = {
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Primary',
  last_test_status: 'passed',
}
const zone = {
  id: 'opaque/zone?one',
  name: 'example.test.',
  kind: 'native',
  rrsets: [],
}
const ok = (data: unknown) => Response.json(data, { status: 200 })

function wrapper({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      {children}
    </QueryClientProvider>
  )
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('authorized zone choices', () => {
  it('retains missing selected targets without duplicating known choices', () => {
    const missingServer = '33333333-3333-4333-8333-333333333333'
    const known = targetKey({
      parent: serverParent(server.id),
      item_id: zone.id,
    })
    const missing = targetKey({
      parent: serverParent(missingServer),
      item_id: zone.id,
    })
    expect(
      zoneChoiceOptions(
        [{ server_id: server.id, server_name: server.name, zone }],
        [known, missing],
      ),
    ).toEqual([
      { value: known, label: zone.name, group: server.name },
      {
        value: missing,
        label: zone.id,
        group: `Unavailable server · ${missingServer}`,
      },
    ])
  })

  it('keeps the known connection name for a selected zone outside the loaded choices', () => {
    const retained = targetKey({
      parent: serverParent(server.id),
      item_id: zone.id,
    })
    expect(zoneChoiceOptions([], [retained], [server])).toEqual([
      { value: retained, label: zone.id, group: server.name },
    ])
  })

  it('includes full-environment zones when the owner has no explicit scoped tuples', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://app.test').pathname

      if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
        return Promise.resolve(ok({ items: [server], total: 1 }))
      if (/^\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/zones$/.test(path))
        return Promise.resolve(ok({ items: [zone] }))
      throw new Error(`unexpected catalog read ${path}`)
    }) as never)
    const { result } = renderHook(
      () => useAuthorizedZoneCatalog(environmentId),
      { wrapper },
    )
    await waitFor(() => expect(result.current.isPending).toBe(false))
    expect(result.current.items).toEqual([
      { server_id: server.id, server_name: server.name, zone },
    ])
    expect(result.current.isError).toBe(false)
  })

  it('uses the same filtered server and zone collections for selected-zone access', async () => {
    const scopedZone = { ...zone, role: 'viewer' }
    vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
      path = new URL(path, 'https://app.test').pathname

      if (/^\/api\/v1\/environments\/[^/]+\/servers$/.test(path))
        return Promise.resolve(ok({ items: [server], total: 1 }))
      if (/^\/api\/v1\/environments\/[^/]+\/servers\/[^/]+\/zones$/.test(path))
        return Promise.resolve(ok({ items: [scopedZone] }))
      throw new Error(`unexpected catalog read ${path}`)
    }) as never)
    const { result } = renderHook(
      () => useAuthorizedZoneCatalog(environmentId),
      { wrapper },
    )
    await waitFor(() => expect(result.current.items).toHaveLength(1))
    expect(result.current.items).toEqual([
      { server_id: server.id, server_name: server.name, zone: scopedZone },
    ])
    expect(result.current.isError).toBe(false)
    expect(result.current.partial).toBe(false)
    expect(result.current.servers).toEqual([server])
  })

  it.each([false, true])(
    'skips failed connections and reports partial choices (other server available: %s)',
    async (available) => {
      const failed = { ...server, id: 'offline', last_test_status: 'failed' }
      const items = available ? [failed, server] : [failed]
      const reads: string[] = []
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
        const path = new URL(
          input instanceof Request ? input.url : input,
          'https://app.test',
        ).pathname
        if (path.endsWith('/servers')) return ok({ items, total: items.length })
        reads.push(path)
        return ok({ items: [zone] })
      })
      const { result } = renderHook(
        () => useAuthorizedZoneCatalog(environmentId),
        { wrapper },
      )
      await waitFor(() => expect(result.current.isPending).toBe(false))
      expect(result.current.partial).toBe(true)
      expect(result.current.isError).toBe(false)
      expect(result.current.servers).toEqual(items)
      expect(result.current.items).toEqual(
        available
          ? [{ server_id: server.id, server_name: server.name, zone }]
          : [],
      )
      expect(reads).toEqual(
        available
          ? [`/api/v1/environments/${environmentId}/servers/${server.id}/zones`]
          : [],
      )
    },
  )

  it('does not enumerate inventory while a zone picker is not requested', () => {
    const read = vi.spyOn(globalThis, 'fetch')
    const { result } = renderHook(
      () => useAuthorizedZoneCatalog(environmentId, false),
      { wrapper },
    )
    expect(result.current.isPending).toBe(false)
    expect(read).not.toHaveBeenCalled()
  })
})
