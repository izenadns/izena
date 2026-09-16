import { describe, expect, it } from 'vite-plus/test'
import { parsePaginationSearch, tablePagination } from './table-search'

describe('list URL state', () => {
  it('restores one-based pages with the shared page-size policy', () => {
    expect(
      tablePagination(parsePaginationSearch({ page: '3', pageSize: '50' })),
    ).toEqual({
      pageIndex: 2,
      pageSize: 50,
    })
    for (const page of [-1, 0, 1.5, Infinity, 'invalid', 2147483648])
      expect(parsePaginationSearch({ page }).page).toBe(1)
    expect(parsePaginationSearch({ pageSize: 17 }).pageSize).toBe(20)
  })
})
