// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { createAppQueryClient } from '@/lib/query/query-client'
import { queryKeys } from '@/lib/query/query-keys'

import {
  invalidateAuditQueries,
  useEnvironmentAudit,
  useParentAudit,
} from './queries'

afterEach(() => vi.restoreAllMocks())

const events = [
  [...queryKeys.audit.all('alpha'), 'filter-choices', 'actor'],
  queryKeys.audit.environment('alpha', { limit: 5 }),
  queryKeys.audit.environmentTrail('beta', {}),
]
const catalogs = [
  queryKeys.environments.catalog,
  queryKeys.parents.catalog('alpha'),
]

describe('audit invalidation families', () => {
  it('invalidates audit families across environments without unrelated resources', async () => {
    const client = new QueryClient()
    for (const key of [...events, ...catalogs]) client.setQueryData(key, [])
    await invalidateAuditQueries(client)
    for (const key of events)
      expect(client.getQueryState(key)?.isInvalidated).toBe(true)
    for (const key of catalogs)
      expect(client.getQueryState(key)?.isInvalidated).toBe(false)
  })
})

const parent = { kind: 'fixture', id: '22222222-2222-4222-8222-222222222222' }
const parentId = `fixture:${parent.id}`
const itemId = 'opaque/item'
const parentPath = `/parents/fixture%3A${parent.id}`

it.each([
  {
    label: 'parent',
    useEvents: () => useParentAudit('alpha', parent, { limit: 5 }),
    key: queryKeys.audit.parent('alpha', parent, { limit: 5 }),
    path: parentPath,
    item: null,
  },
  {
    label: 'selected item',
    useEvents: () => useParentAudit('alpha', parent, { limit: 5, itemId }),
    key: queryKeys.audit.parent('alpha', parent, { limit: 5, item_id: itemId }),
    path: parentPath,
    item: itemId,
  },
  {
    label: 'filtered environment',
    useEvents: () =>
      useEnvironmentAudit('alpha', { parent: parentId, itemId, limit: 4 }),
    key: queryKeys.audit.environment('alpha', {
      limit: 4,
      parent: parentId,
      item_id: itemId,
    }),
    path: '',
    item: itemId,
  },
])(
  'keeps $label history through outages but discards it on denial until a fresh read',
  async ({ useEvents, key, path, item }) => {
    const client = createAppQueryClient()
    client.setDefaultOptions({ queries: { retry: false } })
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    const history = (id: string) => ({ items: [{ id }], next_cursor: null })
    client.setQueryData(key, history('initial'))
    const read = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json(history('previous')))
      .mockResolvedValueOnce(Response.json({}, { status: 503 }))
      .mockResolvedValueOnce(
        Response.json({ code: 'forbidden' }, { status: 403 }),
      )
      .mockResolvedValueOnce(Response.json({}, { status: 503 }))
      .mockResolvedValueOnce(Response.json(history('current')))
    const first = renderHook(useEvents, { wrapper })
    expect(read).not.toHaveBeenCalled()
    await act(() => invalidateAuditQueries(client))
    expect(read).toHaveBeenCalledOnce()
    const [request] = read.mock.calls[0]!
    const url = new URL(
      request instanceof Request ? request.url : request,
      'https://example.test',
    )
    expect(url.pathname).toBe(`/api/v1/environments/alpha${path}/audit-events`)
    expect(url.searchParams.get('parent')).toBe(path ? null : parentId)
    expect(url.searchParams.get('item_id')).toBe(item)
    expect(client.getQueryData(key)).toEqual(history('previous'))
    await act(() => invalidateAuditQueries(client))
    expect(client.getQueryData(key)).toEqual(history('previous'))
    await act(() => invalidateAuditQueries(client))
    expect(client.getQueryData(key)).toBeUndefined()
    first.unmount()
    const { result, unmount } = renderHook(useEvents, { wrapper })
    await waitFor(() => expect(result.current.isError).toBe(true))
    expect(result.current.data).toBeUndefined()
    await act(() => invalidateAuditQueries(client))
    expect(client.getQueryData(key)).toEqual(history('current'))
    unmount()
    client.clear()
  },
)
