import type { PaginationState, SortingState } from '@tanstack/react-table'

export const paginationPageSizeOptions = [10, 20, 50, 100] as const
export const paginationSearchDefaults = { page: 1, pageSize: 20 }
export type PaginationSearch = typeof paginationSearchDefaults

export function searchText(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

export function directorySearchError(term: string) {
  if (term.includes('\0')) return 'Remove the null character from the search.'
  if (Array.from(term).length > 128)
    return 'Use 128 characters or fewer for search.'
  return undefined
}

export function searchChoice<T extends string>(
  value: unknown,
  choices: readonly T[],
  fallback: T,
): T {
  return choices.find((choice) => choice === value) ?? fallback
}

export function parsePageSize(value: unknown): number {
  return (
    paginationPageSizeOptions.find((size) => String(size) === String(value)) ??
    20
  )
}

export function parsePaginationSearch(
  search: Record<string, unknown>,
): PaginationSearch {
  const pageSize = parsePageSize(search.pageSize)
  const page =
    typeof search.page === 'number' || typeof search.page === 'string'
      ? Number(search.page)
      : 1
  return {
    pageSize,
    page:
      Number.isInteger(page) && page > 0 && (page - 1) * pageSize <= 2147483647
        ? page
        : 1,
  }
}

export function tablePagination(search: PaginationSearch): PaginationState {
  return { pageIndex: search.page - 1, pageSize: search.pageSize }
}

export function paginationSearch({
  pageIndex,
  pageSize,
}: PaginationState): PaginationSearch {
  return { page: pageIndex + 1, pageSize }
}

export function tableSorting(sort: string): SortingState {
  return sort
    ? sort.split(',').map((value) => ({
        id: value.replace(/^-/, ''),
        desc: value.startsWith('-'),
      }))
    : []
}

export function sortingSearch(sorting: SortingState) {
  const sort = sorting
    .map(({ id, desc }) => `${desc ? '-' : ''}${id}`)
    .join(',')
  return { sort, page: 1 }
}

export function parseSortingSearch(
  value: unknown,
  columns: readonly string[],
  fallback = '',
): string {
  const sort = searchText(value) || fallback
  const parsed = tableSorting(sort)
  return parsed.length <= columns.length &&
    parsed.every(
      ({ id }, index) =>
        columns.includes(id) &&
        parsed.findIndex((item) => item.id === id) === index,
    )
    ? sort
    : fallback
}
