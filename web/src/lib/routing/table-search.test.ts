import { describe, expect, it } from 'vite-plus/test'
import {
  paginationSearch,
  parsePaginationSearch,
  parseSortingSearch,
  sortingSearch,
  tablePagination,
  tableSorting,
} from './table-search'

describe('list URL state', () => {
  it('restores one-based pages with the shared page-size policy', () => {
    expect(
      tablePagination(parsePaginationSearch({ page: '3', pageSize: '50' })),
    ).toEqual({
      pageIndex: 2,
      pageSize: 50,
    })
    expect(paginationSearch({ pageIndex: 0, pageSize: 10 })).toEqual({
      page: 1,
      pageSize: 10,
    })
    for (const page of [-1, 0, 1.5, Infinity, 'invalid', 2147483648])
      expect(parsePaginationSearch({ page }).page).toBe(1)
    expect(parsePaginationSearch({ pageSize: 17 }).pageSize).toBe(20)
  })

  it('preserves ordered sort directions in URLs and rejects duplicate or unknown columns', () => {
    const columns = ['name', 'status']
    const sort = parseSortingSearch('-status,name', columns)
    const sorting = tableSorting(sort)
    expect(sorting).toEqual([
      { id: 'status', desc: true },
      { id: 'name', desc: false },
    ])
    expect(sortingSearch(sorting)).toEqual({ sort: '-status,name', page: 1 })
    for (const invalid of [
      'name,name',
      'name,-name',
      'actions',
      'status,',
      ['status'],
    ]) {
      expect(parseSortingSearch(invalid, columns)).toBe('')
      expect(parseSortingSearch(invalid, columns, 'name')).toBe('name')
    }
  })
})
