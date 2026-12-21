import { describe, expect, it } from 'vite-plus/test'

import { collectPaginatedItems } from './pagination'

describe('complete API catalogs', () => {
  it('includes entries beyond the first public API page', async () => {
    const entries = Array.from({ length: 201 }, (_, index) => ({
      id: String(index),
    }))
    const offsets: number[] = []
    const result = await collectPaginatedItems(async ({ limit, offset }) => {
      offsets.push(offset)
      return {
        items: entries.slice(offset, offset + limit),
        total: entries.length,
      }
    })
    expect(result).toEqual(entries)
    expect(offsets).toEqual([0, 100, 200])
  })

  it.each([
    { items: [], total: 2 },
    { items: [], total: 1 },
    { items: [{ id: 'a' }], total: 2 },
    { items: [{ id: 'b' }], total: 3 },
    { items: [{ id: 'b' }, { id: 'c' }], total: 2 },
  ])('rejects an inconsistent continuation %o', async (page) => {
    await expect(
      collectPaginatedItems(async ({ offset }) =>
        offset ? page : { items: [{ id: 'a' }], total: 2 },
      ),
    ).rejects.toThrow('directory changed')
  })

  it('stops requesting pages when the owning query is cancelled', async () => {
    const controller = new AbortController()
    let reads = 0
    await expect(
      collectPaginatedItems(async () => {
        reads++
        controller.abort()
        return { items: [{ id: 'a' }], total: 2 }
      }, controller.signal),
    ).rejects.toThrow()
    expect(reads).toBe(1)
  })
})
