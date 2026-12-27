// @vitest-environment jsdom

import { serverParent } from '@/features/servers/server-parent'
import { queryKeys } from '@/lib/query/query-keys'
import { createAppQueryClient } from '@/lib/query/query-client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, expect, it, vi } from 'vite-plus/test'

import { combineZonePagination, useZonePages } from './use-zone-pages'

function requestURL(input: RequestInfo | URL) {
  return new URL(
    typeof input === 'string'
      ? input
      : input instanceof URL
        ? input.href
        : input.url,
    'https://app.test',
  )
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

it('keeps earlier pages and advances other connections when retrying a failed cursor', async () => {
  const requests: string[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = requestURL(input)
    const server = url.pathname.split('/').at(-2)!
    const cursor = url.searchParams.get('cursor')
    requests.push(`${server}:${cursor ?? 'first'}`)
    if (server === 'failed' && cursor !== null)
      return Response.json({}, { status: 503 })
    return Response.json({
      items: [{ id: `${server}:${cursor ?? 'first'}` }],
      ...(cursor === 'end' ? {} : { next_cursor: cursor ? 'end' : 'next' }),
    })
  })
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const { result } = renderHook(
    () => {
      const servers = useZonePages('environment', [
        { id: 'failed' },
        { id: 'healthy' },
      ])
      return {
        servers,
        pagination: combineZonePagination(
          servers.map(({ pagination }) => pagination),
        ),
      }
    },
    { wrapper },
  )
  await waitFor(() =>
    expect(result.current.servers.every(({ first }) => first.isSuccess)).toBe(
      true,
    ),
  )
  expect(requests).toEqual(['failed:first', 'healthy:first'])

  act(() => result.current.pagination.loadMore())
  await waitFor(() => expect(result.current.pagination.error).toBe(true))
  await waitFor(() =>
    expect(result.current.servers[1]?.items.map(({ id }) => id)).toEqual([
      'healthy:first',
      'healthy:next',
    ]),
  )
  expect(result.current.servers[0]?.items.map(({ id }) => id)).toEqual([
    'failed:first',
  ])

  act(() => result.current.pagination.loadMore())
  await waitFor(() =>
    expect(result.current.servers[1]?.items.map(({ id }) => id)).toEqual([
      'healthy:first',
      'healthy:next',
      'healthy:end',
    ]),
  )
  expect(requests.filter((request) => request === 'failed:next')).toHaveLength(
    2,
  )
  expect(result.current.servers[0]?.items.map(({ id }) => id)).toEqual([
    'failed:first',
  ])
})

it('requires a new continuation after an inventory refresh or scope change', async () => {
  const requests: [string, string | null][] = []
  let generation = 0
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = requestURL(input)
    const environment = url.pathname.split('/')[4]!
    const cursor = url.searchParams.get('cursor')
    requests.push([environment, cursor])
    return Response.json({
      items: [{ id: cursor ?? `first-${generation}` }],
      ...(cursor ? {} : { next_cursor: `page-${generation}` }),
    })
  })
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const { result, rerender } = renderHook(
    ({ environment }) => useZonePages(environment, [{ id: 'server' }])[0]!,
    {
      wrapper,
      initialProps: { environment: 'first' },
    },
  )
  await waitFor(() =>
    expect(result.current.items.map(({ id }) => id)).toEqual(['first-0']),
  )
  act(() => result.current.pagination.loadMore())
  await waitFor(() =>
    expect(result.current.items.map(({ id }) => id)).toEqual([
      'first-0',
      'page-0',
    ]),
  )

  generation = 1
  await act(async () => {
    await client.invalidateQueries({
      queryKey: queryKeys.items.all('first', serverParent('server')),
      exact: true,
    })
  })
  await waitFor(() =>
    expect(result.current.items.map(({ id }) => id)).toEqual(['first-1']),
  )
  expect(requests).toEqual([
    ['first', null],
    ['first', 'page-0'],
    ['first', null],
  ])

  act(() => result.current.pagination.loadMore())
  await waitFor(() =>
    expect(result.current.items.map(({ id }) => id)).toEqual([
      'first-1',
      'page-1',
    ]),
  )
  rerender({ environment: 'second' })
  await waitFor(() => expect(requests.at(-1)).toEqual(['second', null]))
  await waitFor(() =>
    expect(result.current.items.map(({ id }) => id)).toEqual(['first-1']),
  )
})

it('keeps a denied first page hidden through a failed retry before the catalog updates', async () => {
  const client = createAppQueryClient()
  const queryKey = queryKeys.items.all('environment', serverParent('server'))
  client.setQueryDefaults(queryKey, { retryDelay: 0 })
  let status = 200
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    Response.json(status === 200 ? { items: [{ id: 'zone' }] } : {}, {
      status,
    }),
  )
  const { result } = renderHook(
    () => useZonePages('environment', [{ id: 'server' }])[0]!,
    {
      wrapper: ({ children }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      ),
    },
  )
  await waitFor(() => expect(result.current.items).toHaveLength(1))
  for (const failure of [403, 503]) {
    status = failure
    await client.invalidateQueries({ queryKey })
    await waitFor(() =>
      expect(result.current.first.error).toMatchObject({ status }),
    )
    expect(result.current.items).toHaveLength(0)
  }
  status = 200
  await client.invalidateQueries({ queryKey })
  await waitFor(() => expect(result.current.items).toHaveLength(1))
})

it.each([401, 403, 404, 409])(
  'clears prior rows and restarts the first page when continuation returns %i',
  async (status) => {
    let releaseRefresh!: () => void
    const refresh = new Promise<void>((resolve) => {
      releaseRefresh = resolve
    })
    const cursors: (string | null)[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const cursor = requestURL(input).searchParams.get('cursor')
      cursors.push(cursor)
      if (cursor) return Response.json({}, { status })
      if (cursors.length === 1)
        return Response.json({
          items: [{ id: 'formerly-accessible' }],
          next_cursor: 'next',
        })
      await refresh
      return Response.json({ items: [{ id: 'currently-accessible' }] })
    })
    const client = new QueryClient()
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    )
    const { result } = renderHook(
      () => useZonePages('environment', [{ id: 'server' }])[0]!,
      { wrapper },
    )
    await waitFor(() =>
      expect(result.current.items.map(({ id }) => id)).toEqual([
        'formerly-accessible',
      ]),
    )
    act(() => result.current.pagination.loadMore())
    await waitFor(() => expect(result.current.items).toHaveLength(0))
    await waitFor(() => expect(cursors).toEqual([null, 'next', null]))
    releaseRefresh()
    await waitFor(() =>
      expect(result.current.items.map(({ id }) => id)).toEqual([
        'currently-accessible',
      ]),
    )
    expect(result.current.pagination.hasMore).toBe(false)
  },
)
