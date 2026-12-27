import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { listAuditFilterChoices } from './api'

afterEach(() => vi.restoreAllMocks())

describe('audit filter requests', () => {
  it('uses the independent choice-page limit and forwards filters and cancellation', async () => {
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(Response.json({ items: [], next_cursor: null }))
    const signal = new AbortController().signal

    await listAuditFilterChoices(
      'env',
      'actor',
      {
        actorKind: 'system',
        parent: 'fixture:22222222-2222-4222-8222-222222222222',
        itemId: 'opaque/?one,two',
        query: 'history',
        limit: 20,
      },
      'choices-only',
      signal,
    )

    const [input, init] = fetch.mock.calls[0] ?? []
    const url = new URL(input as string, 'https://app.test')
    expect(url.pathname).toBe('/api/v1/environments/env/audit-filter-choices')
    expect(Object.fromEntries(url.searchParams)).toEqual({
      dimension: 'actor',
      limit: '100',
      cursor: 'choices-only',
      actor_kind: 'system',
      parent: 'fixture:22222222-2222-4222-8222-222222222222',
      item_id: 'opaque/?one,two',
      q: 'history',
    })
    expect(init?.signal).toBe(signal)
  })
})
