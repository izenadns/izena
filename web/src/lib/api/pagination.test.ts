import { describe, expect, it } from 'vite-plus/test'

import { collectPaginatedItems } from './pagination'

describe('complete API catalogs', () => {
  it('includes entries beyond the first public API page', async () => {
    const entries = Array.from({ length: 201 }, (_, index) => index)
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

  it('does not present a prematurely empty page as a complete catalog', async () => {
    await expect(
      collectPaginatedItems(async () => ({ items: [], total: 1 })),
    ).rejects.toThrow('directory changed')
  })

  it('stops requesting pages when the owning query is cancelled', async () => {
    const controller = new AbortController()
    let reads = 0
    await expect(
      collectPaginatedItems(async () => {
        reads++
        controller.abort()
        return { items: [1], total: 2 }
      }, controller.signal),
    ).rejects.toThrow()
    expect(reads).toBe(1)
  })
})
